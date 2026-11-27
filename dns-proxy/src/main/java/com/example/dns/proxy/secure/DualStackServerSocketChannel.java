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

package com.example.dns.proxy.secure;

import com.example.dns.proxy.ListenBinding;
import io.netty.channel.socket.nio.NioServerSocketChannel;

import java.io.IOException;
import java.net.SocketOption;

/**
 * 自带 IPv6 双栈语义的 Netty NIO 服务端 channel（DoT/DoH 专用）。
 *
 * <p>背景：Netty 4.1 的 {@code ChannelOption} 不提供 {@code IPV6_V6ONLY}
 * （仅 epoll-native 传输有，项目零 native 依赖红线不可用），且
 * {@code NioServerSocketChannel#javaChannel()} 是 protected 方法，
 * 外部 handler 无法触及尚未绑定的底层 socket。本类通过继承合法访问
 * {@code javaChannel()}，在构造期（channel 已打开、尚未 bind，
 * JDK 要求 {@code IPV6_V6ONLY} 必须 bind 前设置）对底层
 * {@link java.net.ServerSocket} 显式设置 {@code IPV6_V6ONLY=false}，
 * 使绑定 {@code [::]} 时在 Windows/macOS 上同样接收 IPv4 流量。</p>
 *
 * <p>JDK 差异：IBM Semeru/OpenJ9 未提供 {@code StandardSocketOptions.IPV6_V6ONLY}
 * 常量，此时跳过设置，行为退回操作系统默认（Windows/Linux 默认即双栈）。</p>
 */
final class DualStackServerSocketChannel extends NioServerSocketChannel {

    DualStackServerSocketChannel() {
        SocketOption<Boolean> v6Only = ListenBinding.ipv6V6OnlyOption();
        if (v6Only == null) {
            return;
        }
        try {
            javaChannel().socket().setOption(v6Only, false);
        } catch (IOException | RuntimeException e) {
            System.err.println("[WARN] Netty 服务端 socket 设置 IPV6_V6ONLY=false 失败（"
                    + e.getMessage() + "），双栈行为将取决于操作系统默认值");
        }
    }
}
