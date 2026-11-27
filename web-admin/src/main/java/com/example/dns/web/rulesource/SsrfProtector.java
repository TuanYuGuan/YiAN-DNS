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

package com.example.dns.web.rulesource;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * SSRF 硬核拦截器（雷区 7，当前阶段 IPv4 Only）：
 * <ul>
 *   <li>协议仅 http/https；端口 1..65535；</li>
 *   <li>解析结果过滤出 IPv4：双栈域名忽略 IPv6、仅用 A 记录继续内网段校验；
 *       仅解析出 IPv6（含纯 AAAA 域名与 IPv6 字面量）才抛
 *       {@code SsrfException("当前仅支持 IPv4 下载源，域名仅解析出 IPv6: …")}；</li>
 *   <li>IPv4 逐段拦截内网/保留地址：0.0.0.0/8、10/8、100.64/10、127/8、169.254/16、
 *       172.16/12、192.0.0/24、192.0.2/24、192.168/16、198.18/15、198.51.100/24、
 *       203.0.113/24、224/4（组播）、240/4（保留）；</li>
 *   <li>防 DNS 重绑定（<b>仅 http 生效</b>）：{@link #pinningProxySelector()} 在
 *       <b>建立连接前</b>重新解析并校验，再把连接钉死到已校验的 IPv4 字面地址
 *       （HttpClient 经该“代理”直连目标端口）。<b>https 目标不得用 HTTP 代理钉 IP</b>：
 *       JDK HttpClient 会向“代理”（此时即目标 443 端口）发送<b>明文 CONNECT</b> 建隧道，
 *       Cloudflare/Apache 以 400 拒绝，客户端抛 {@code Tunnel failed, got: 400}
 *       （2026-11-26 联调实锤）。故 https 一律 {@link Proxy#NO_PROXY 直连}，其每一跳仍
 *       经 {@link #validate(URI)} 做协议/IPv4/内网段校验，只是不再做连接期 IP 钉死。</li>
 * </ul>
 *
 * <p>副作用（预期行为，已在交付说明中登记）：只有 AAAA 记录的域名必然失败；
 * 同时含 A/AAAA 的双栈域名按“仅走 A 记录、忽略 IPv6”口径放行。</p>
 */
public final class SsrfProtector {

    /** 可注入的主机解析器（测试用假 DNS，生产为 InetAddress::getAllByName）。 */
    @FunctionalInterface
    public interface HostResolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    private final HostResolver resolver;
    /** 仅测试构建放行回环/内网（生产构造恒为 false，公网段校验不依赖该开关）。 */
    private final boolean allowNonPublicForTest;
    private final AtomicInteger pinCounter = new AtomicInteger();

    /** 生产构造：真实 DNS + 全量地址段拦截。 */
    public SsrfProtector() {
        this(InetAddress::getAllByName, false);
    }

    /** 测试构造（同包可见）：注入假解析器 / 放行内网以便本地 HttpServer 联调。 */
    SsrfProtector(HostResolver resolver, boolean allowNonPublicForTest) {
        this.resolver = resolver == null ? InetAddress::getAllByName : resolver;
        this.allowNonPublicForTest = allowNonPublicForTest;
    }

    /**
     * 校验下载 URI 并返回通过校验的 IPv4 地址列表。
     * 双栈解析结果过滤出 IPv4 后继续校验（忽略 IPv6）；仅解析出 IPv6 才抛
     * {@link SsrfException}，文案包含“当前仅支持 IPv4 下载源，域名仅解析出 IPv6”。
     * 任一 IPv4 命中内网/保留段同样整体拒绝。
     */
    public List<InetAddress> validate(URI uri) {
        if (uri == null) {
            throw new SsrfException("下载地址为空");
        }
        String scheme = uri.getScheme();
        if (scheme == null
                || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
            throw new SsrfException("下载地址仅允许 http/https 协议: " + uri);
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new SsrfException("下载地址缺少主机名: " + uri);
        }
        int port = uri.getPort();
        if (port != -1 && (port < 1 || port > 65535)) {
            throw new SsrfException("下载地址端口越界: " + port);
        }
        // IPv6 字面量 URI 形如 http://[::1]/ ，解析前去掉方括号
        String queryHost = host.startsWith("[") && host.endsWith("]")
                ? host.substring(1, host.length() - 1) : host;
        InetAddress[] resolved;
        try {
            resolved = resolver.resolve(queryHost);
        } catch (UnknownHostException e) {
            throw new SsrfException("域名解析失败: " + host + "（" + e.getMessage() + "）");
        }
        if (resolved == null || resolved.length == 0) {
            throw new SsrfException("域名未解析到任何地址: " + host);
        }
        List<InetAddress> approved = new ArrayList<>(resolved.length);
        for (InetAddress address : resolved) {
            // 双栈域名只取 A 记录：IPv6 直接忽略，不参与内网段校验与钉 IP
            if (!(address instanceof Inet4Address)) {
                continue;
            }
            rejectIfNonPublic((Inet4Address) address, host);
            approved.add(address);
        }
        if (approved.isEmpty()) {
            // 仅解析出 IPv6（纯 AAAA 域名 / IPv6 字面量）
            throw new SsrfException("当前仅支持 IPv4 下载源，域名仅解析出 IPv6: "
                    + uri.getHost());
        }
        return List.copyOf(approved);
    }

    /**
     * 连接期选择器：HttpClient 每次请求（含重定向每一跳）都会先调 {@code select}，
     * 此处重新解析 + 重新校验。<b>http</b> 目标把连接钉到已校验的 IPv4 地址，杜绝
     * “校验时 A 记录、连接时重绑内网”的 DNS 重绑定窗口（双栈只钉 IPv4 子集）；
     * <b>https</b> 目标返回 {@link Proxy#NO_PROXY}（直连）——HTTP 代理隧道对 https 会
     * 走明文 CONNECT，被目标 443 以 400 拒绝（{@code Tunnel failed, got: 400}），
     * 故 https 不做连接期钉 IP，仅保留每跳 {@link #validate(URI)} 校验。
     */
    public ProxySelector pinningProxySelector() {
        return new ProxySelector() {
            @Override
            public List<Proxy> select(URI uri) {
                // 每一跳（含重定向目标）都重新校验：保留协议/IPv4/内网段拦截
                List<InetAddress> approved = validate(uri);
                // https 目标不得用 HTTP 代理钉 IP：JDK HttpClient 会向“代理”
                // （此时即目标 443 端口）发送明文 CONNECT 建立隧道，Cloudflare/Apache
                // 以 400 拒绝，客户端抛 "Tunnel failed, got: 400"。故一律直连，
                // 其地址校验已由上面的 validate(uri) 完成（保留 SSRF 内网段拦截）。
                if ("https".equalsIgnoreCase(uri.getScheme())) {
                    return List.of(Proxy.NO_PROXY);
                }
                int port = uri.getPort() != -1 ? uri.getPort() : 80;
                InetAddress pinned = approved.get(
                        Math.floorMod(pinCounter.getAndIncrement(), approved.size()));
                return List.of(new Proxy(Proxy.Type.HTTP,
                        new InetSocketAddress(pinned, port)));
            }

            @Override
            public void connectFailed(URI uri, SocketAddress address, IOException failure) {
                // 连接失败交由上层超时/错误处理，不在此重试
            }
        };
    }

    private void rejectIfNonPublic(Inet4Address address, String host) {
        if (allowNonPublicForTest) {
            // 测试专用放行：仅用于本地 HttpServer 联调，生产路径不会经过此分支
            return;
        }
        byte[] bytes = address.getAddress();
        int b0 = bytes[0] & 0xFF;
        int b1 = bytes[1] & 0xFF;
        int b2 = bytes[2] & 0xFF;
        String literal = address.getHostAddress();
        boolean nonPublic =
                b0 == 0                                    // 0.0.0.0/8
                || b0 == 10                                // 10.0.0.0/8
                || (b0 == 100 && b1 >= 64 && b1 <= 127)    // 100.64.0.0/10 CGNAT
                || b0 == 127                               // 127.0.0.0/8 回环
                || (b0 == 169 && b1 == 254)                // 169.254.0.0/16 链路本地
                || (b0 == 172 && b1 >= 16 && b1 <= 31)     // 172.16.0.0/12
                || (b0 == 192 && b1 == 0 && b2 == 0)       // 192.0.0.0/24
                || (b0 == 192 && b1 == 0 && b2 == 2)       // 192.0.2.0/24 TEST-NET-1
                || (b0 == 192 && b1 == 168)                // 192.168.0.0/16
                || (b0 == 198 && (b1 == 18 || b1 == 19))   // 198.18.0.0/15 基准测试
                || (b0 == 198 && b1 == 51 && b2 == 100)    // 198.51.100.0/24 TEST-NET-2
                || (b0 == 203 && b1 == 0 && b2 == 113)     // 203.0.113.0/24 TEST-NET-3
                || b0 >= 224;                              // 224/4 组播 + 240/4 保留
        if (nonPublic) {
            throw new SsrfException("目标为内网/保留地址，已拒绝: "
                    + literal + "（主机 " + host + "）");
        }
    }
}