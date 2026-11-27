/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.proxy;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.SocketOption;
import java.net.StandardSocketOptions;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * IPv6 监听支撑工具：各传输监听器共用的双栈 socket 选项设置与横幅地址描述。
 *
 * <p>双栈语义与平台差异（核心陷阱）：
 * <ul>
 *   <li>绑定 {@code ::} 后能否同时收到 IPv4 报文取决于 {@code IPV6_V6ONLY}：
 *       Windows（Vista 起）与 Linux 内核默认均为 false（双栈），macOS/BSD 默认 true（纯 IPv6）。
 *       因此本类在 bind 前显式设置 {@code IPV6_V6ONLY=false}，各平台行为对齐（RFC 3493 语义）。</li>
 *   <li>JDK 规定 {@code IPV6_V6ONLY} 只允许在 socket 绑定之前设置；
 *       {@code ServerSocket} 天然是「创建/绑定」两步，直接补一次 {@code setOption} 即可；
 *       {@code DatagramSocket} 的 {@code new DatagramSocket(addr)} 构造即绑定，
 *       必须拆成 {@code new DatagramSocket(null)} → {@code setOption} → {@code bind} 三步，
 *       这正是 UDP 与 TCP 绑定写法不同的原因。</li>
 *   <li>JDK 实现差异：{@code StandardSocketOptions.IPV6_V6ONLY} 在 HotSpot（JDK 7+）存在，
 *       IBM Semeru/OpenJ9（实测 21.0.13）未实现该常量。本类以反射探测：
 *       存在则显式设置；缺失时各传输退回「OS 默认语义」并输出一次 WARN
 *       （Windows 11 环境下绑定 [::] 的 IPv6 双栈行为符合操作系统预期，实测 IPv4 与 IPv6
 *       客户端同时可达；macOS 等其它系统请按需验证）。</li>
 *   <li>Netty（DoT/DoH）仅在 {@link #isV6OnlyOptionSupported()} 为 true 时
 *       设置 {@code bootstrap.option(ChannelOption.IPV6_V6ONLY, false)}——选项在 bind 前
 *       应用到服务端 channel，语义与 JDK 通道一致；不支持时不设置，避免在 OpenJ9 上触发
 *       Netty 对缺失 JDK 常量的 NoSuchFieldError 路径。</li>
 *   <li>Kwik（DoQ）复用外部传入的 {@link DatagramSocket}（Receiver 直接
 *       {@code socket.receive}，回包走 {@code socket.send(packet)}），地址族对 Kwik 透明，
 *       双栈选项由本类在创建 socket 时完成，Kwik 的 ServerConnector 无需改动。</li>
 *   <li>JDK {@code HttpServer}（Web 管理面）不暴露底层 socket，无法设置该选项，
 *       绑定 {@code ::} 后 IPv4 可达性随系统默认——已在配置注释与本提示中说明。</li>
 * </ul>
 *
 * <p>兼容性红线：仅当监听地址本身是 IPv6（{@link Inet6Address}）时才走双栈路径；
 * IPv4 路径的 socket 创建方式与升级前完全一致，默认配置（ipv6Enabled=false）行为零变化。
 */
public final class ListenBinding {

    /** 反射探测的 IPV6_V6ONLY 选项；null 表示当前 JDK 不提供该 API（如 OpenJ9 21）。 */
    private static final SocketOption<Boolean> IPV6_V6ONLY = findIpv6V6Only();

    /** 不支持提示只打一次，避免每次绑定刷屏。 */
    private static final AtomicBoolean UNSUPPORTED_WARNED = new AtomicBoolean();

    private ListenBinding() {
    }

    @SuppressWarnings("unchecked")
    private static SocketOption<Boolean> findIpv6V6Only() {
        try {
            Field field = StandardSocketOptions.class.getField("IPV6_V6ONLY");
            return (SocketOption<Boolean>) field.get(null);
        } catch (ReflectiveOperationException | RuntimeException e) {
            return null;
        }
    }

    /** 当前 JDK 是否可以显式设置 IPV6_V6ONLY（HotSpot=true，OpenJ9/Semeru=false）。 */
    public static boolean isV6OnlyOptionSupported() {
        return IPV6_V6ONLY != null;
    }

    /**
     * 暴露反射探测到的 IPV6_V6ONLY 选项对象，供 Netty 服务端 channel 在 bind 前设置
     * （Netty NIO 的 ChannelOption 不含 IPV6_V6ONLY，需直达 JDK socket）；null 表示 JDK 不支持。
     */
    public static SocketOption<Boolean> ipv6V6OnlyOption() {
        return IPV6_V6ONLY;
    }

    /** 监听地址是否为 IPv6（含通配 {@code ::}）。未解析地址按非 IPv6 处理。 */
    public static boolean isIpv6(InetSocketAddress address) {
        return address != null && address.getAddress() instanceof Inet6Address;
    }

    /**
     * 按地址族打开 UDP 套接字：
     * IPv6 → unbound 创建后先设 {@code IPV6_V6ONLY=false} 再绑定（双栈）；
     * IPv4 → 与升级前一致的 {@code new DatagramSocket(addr)}。
     * JDK 不支持该选项时仅 WARN，退回 OS 默认语义（Windows/Linux 默认即双栈）。
     */
    public static DatagramSocket openDatagramSocket(InetSocketAddress bindAddress) throws IOException {
        if (!isIpv6(bindAddress)) {
            return new DatagramSocket(bindAddress);
        }
        DatagramSocket socket = new DatagramSocket(null);
        try {
            applyDualStack(socket::setOption, "DatagramSocket");
            socket.bind(bindAddress);
        } catch (IOException | RuntimeException e) {
            socket.close();
            throw e;
        }
        return socket;
    }

    /**
     * 按地址族准备 TCP 监听套接字：IPv6 时在 bind 前设 {@code IPV6_V6ONLY=false}，
     * IPv4 时不做任何选项改动（与升级前一致）。调用方负责随后的 bind 与异常回收。
     */
    public static void prepareServerSocket(ServerSocket socket, InetSocketAddress bindAddress) {
        if (!isIpv6(bindAddress)) {
            return;
        }
        applyDualStack(socket::setOption, "ServerSocket");
    }

    /** 设置 IPV6_V6ONLY=false；JDK/平台不支持时输出一次 WARN 并返回，由调用方继续 bind。 */
    private static void applyDualStack(ThrowingOptionSetter setter, String socketKind) {
        if (IPV6_V6ONLY == null) {
            warnUnsupported(socketKind);
            return;
        }
        try {
            setter.set(IPV6_V6ONLY, false);
        } catch (IOException | UnsupportedOperationException | IllegalArgumentException e) {
            System.err.println("[WARN] " + socketKind + " 设置 IPV6_V6ONLY=false 失败（"
                    + e.getMessage() + "），双栈行为将取决于操作系统默认值");
        }
    }

    private static void warnUnsupported(String socketKind) {
        if (UNSUPPORTED_WARNED.compareAndSet(false, true)) {
            System.err.println("[WARN] 当前 JDK 未提供 StandardSocketOptions.IPV6_V6ONLY"
                    + "（如 IBM Semeru/OpenJ9），" + socketKind
                    + " 绑定 [::] 后双栈行为取决于操作系统默认值："
                    + "在 Windows 11 环境下绑定 [::] 的 IPv6 双栈行为符合操作系统预期；"
                    + "macOS 等其它系统请按需验证");
        }
    }

    @FunctionalInterface
    private interface ThrowingOptionSetter {
        <T> void set(SocketOption<T> name, T value) throws IOException;
    }

    /**
     * 启动横幅地址描述：
     * {@code [::]:53 (IPv6 双栈)} / {@code [::1]:53 (IPv6)} / {@code 0.0.0.0:53 (IPv4)}。
     * IPv6 字面量按 RFC 3986 加方括号，避免与端口冒号混淆。
     */
    public static String describe(InetSocketAddress address) {
        if (address == null) {
            return "未知";
        }
        InetAddress inet = address.getAddress();
        if (inet instanceof Inet6Address v6) {
            String host = v6.isAnyLocalAddress() ? "[::]"
                    : "[" + v6.getHostAddress() + "]";
            return host + ":" + address.getPort()
                    + (v6.isAnyLocalAddress() ? " (IPv6 双栈)" : " (IPv6)");
        }
        String host = inet == null ? String.valueOf(address.getHostString()) : inet.getHostAddress();
        return host + ":" + address.getPort() + " (IPv4)";
    }
}
