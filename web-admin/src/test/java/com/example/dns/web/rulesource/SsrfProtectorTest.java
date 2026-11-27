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

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.Proxy;
import java.net.URI;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SSRF 防护测试（验收 1）：IPv4 Only 强校验、内网/保留地址拦截、
 * 仅 IPv6 拒绝文案、双栈仅走 A 记录、非 http 协议拒绝、钉 IP 选择器行为。
 */
class SsrfProtectorTest {

    private final SsrfProtector protector = new SsrfProtector();

    @Test
    void rejectsLoopbackIpv4() {
        SsrfException ex = assertThrows(SsrfException.class,
                () -> protector.validate(URI.create("http://127.0.0.1/list.txt")));
        assertTrue(ex.getMessage().contains("内网/保留地址"), ex.getMessage());
    }

    @Test
    void rejectsPrivateAndReservedIpv4Ranges() {
        String[] blocked = {
                "10.1.2.3", "100.64.0.1", "169.254.169.254", "172.16.0.1",
                "192.168.1.1", "0.0.0.0", "198.18.0.1", "198.51.100.7",
                "203.0.113.9", "224.0.0.1", "255.255.255.255", "192.0.2.55"
        };
        for (String ip : blocked) {
            SsrfException ex = assertThrows(SsrfException.class,
                    () -> protector.validate(URI.create("http://" + ip + "/x.txt")),
                    "应拦截: " + ip);
            assertTrue(ex.getMessage().contains("内网/保留地址"),
                    ip + " -> " + ex.getMessage());
        }
    }

    @Test
    void rejectsIpv6LiteralWithRequiredMessage() {
        // 仅解析出 IPv6（字面量）：文案必须包含“当前仅支持 IPv4 下载源”
        SsrfException ex = assertThrows(SsrfException.class,
                () -> protector.validate(URI.create("http://[::1]/list.txt")));
        assertTrue(ex.getMessage().contains("当前仅支持 IPv4 下载源"), ex.getMessage());
        assertTrue(ex.getMessage().contains("仅解析出 IPv6"), ex.getMessage());
    }

    @Test
    void ipv6OnlyDomainRejected() {
        // 纯 AAAA 域名：无可用 A 记录，拒绝并带主机名
        SsrfProtector fake = new SsrfProtector(
                host -> new InetAddress[]{InetAddress.getByName("2001:db8::1")}, false);
        SsrfException ex = assertThrows(SsrfException.class,
                () -> fake.validate(URI.create("https://only-aaaa.example/list.txt")));
        assertTrue(ex.getMessage().contains("当前仅支持 IPv4 下载源"), ex.getMessage());
        assertTrue(ex.getMessage().contains("仅解析出 IPv6"), ex.getMessage());
        assertTrue(ex.getMessage().contains("only-aaaa.example"), ex.getMessage());
    }

    @Test
    void dualStackDomainUsesIpv4Only() throws Exception {
        // 双栈域名：忽略 IPv6，仅用 A 记录继续内网段校验并返回 IPv4 子集
        SsrfProtector fake = new SsrfProtector(host -> new InetAddress[]{
                InetAddress.getByName("93.184.216.34"), InetAddress.getByName("2606:2800::1")
        }, false);
        List<InetAddress> approved = fake.validate(URI.create("http://dual.example/list.txt"));
        assertEquals(1, approved.size(), "双栈应只返回通过校验的 IPv4");
        assertTrue(approved.get(0) instanceof java.net.Inet4Address);
        assertEquals("93.184.216.34", approved.get(0).getHostAddress());
    }

    @Test
    void dualStackDomainWithPrivateIpv4StillRejected() {
        // 双栈中 A 记录为内网地址：忽略 IPv6 不等于放行内网，仍须拒绝
        SsrfProtector fake = new SsrfProtector(host -> new InetAddress[]{
                InetAddress.getByName("192.168.1.1"), InetAddress.getByName("2606:2800::1")
        }, false);
        SsrfException ex = assertThrows(SsrfException.class,
                () -> fake.validate(URI.create("http://dual-priv.example/list.txt")));
        assertTrue(ex.getMessage().contains("内网/保留地址"), ex.getMessage());
    }

    @Test
    void rejectsNonHttpSchemes() {
        assertThrows(SsrfException.class,
                () -> protector.validate(URI.create("file:///etc/passwd")));
        assertThrows(SsrfException.class,
                () -> protector.validate(URI.create("ftp://1.1.1.1/x")));
    }

    @Test
    void acceptsPublicIpv4Literal() throws Exception {
        List<InetAddress> approved = protector.validate(URI.create("http://1.1.1.1/list.txt"));
        assertEquals(1, approved.size());
        assertTrue(approved.get(0) instanceof java.net.Inet4Address);
    }

    @Test
    void acceptsPublicIpv4LiteralViaFakeResolver() throws Exception {
        SsrfProtector fake = new SsrfProtector(
                host -> new InetAddress[]{InetAddress.getByName("8.8.8.8")}, false);
        assertEquals(1, fake.validate(URI.create("https://public.example/a.txt")).size());
    }

    @Test
    void rejectsUnresolvableHost() {
        SsrfProtector fake = new SsrfProtector(host -> {
            throw new java.net.UnknownHostException("no dns");
        }, false);
        SsrfException ex = assertThrows(SsrfException.class,
                () -> fake.validate(URI.create("http://nx.example/a.txt")));
        assertTrue(ex.getMessage().contains("解析失败"), ex.getMessage());
    }

    @Test
    void rejectsOutOfRangePort() {
        assertThrows(SsrfException.class,
                () -> protector.validate(URI.create("http://1.1.1.1:99999/a.txt")));
    }

    @Test
    void testConstructorAllowsLoopbackForLocalServer() {
        SsrfProtector local = new SsrfProtector(InetAddress::getAllByName, true);
        assertTrue(local.validate(URI.create("http://127.0.0.1:8080/x")).size() >= 1,
                "测试构造应放行回环地址以便本地 HttpServer 联调");
        assertFalse(protector == local);
    }

    @Test
    void pinningSelectorPinsConnectionToValidatedIpv4() throws Exception {
        SsrfProtector fake = new SsrfProtector(
                host -> new InetAddress[]{InetAddress.getByName("1.1.1.1")}, false);
        List<java.net.Proxy> proxies = fake.pinningProxySelector()
                .select(URI.create("http://pin.example:8080/a.txt"));
        assertEquals(1, proxies.size());
        Proxy proxy = proxies.get(0);
        assertEquals(Proxy.Type.HTTP, proxy.type());
        java.net.InetSocketAddress address = (java.net.InetSocketAddress) proxy.address();
        assertEquals("1.1.1.1", address.getAddress().getHostAddress(), "连接必须钉在已校验地址");
        assertEquals(8080, address.getPort(), "端口取自目标 URI");
    }

    @Test
    void pinningSelectorUsesDirectConnectionForHttps() throws Exception {
        // https 不得返回 HTTP 代理：否则 JDK 向目标 443 发明文 CONNECT，
        // Cloudflare/Apache 回 400 → "Tunnel failed, got: 400"（2026-11-26 联调实锤）
        SsrfProtector fake = new SsrfProtector(
                host -> new InetAddress[]{InetAddress.getByName("1.1.1.1")}, false);
        List<java.net.Proxy> proxies = fake.pinningProxySelector()
                .select(URI.create("https://api.yiancloud.com.cn/api/v1/sources/x/download"));
        assertEquals(1, proxies.size());
        assertEquals(Proxy.Type.DIRECT, proxies.get(0).type(),
                "https 目标必须直连（NO_PROXY），不得走 HTTP 代理隧道");
    }

    @Test
    void httpsSelectorStillRejectsInternalAddress() {
        // https 虽改为直连，但每跳仍先经 validate：内网/保留段依旧被拒
        SsrfProtector protector = new SsrfProtector(
                host -> new InetAddress[]{InetAddress.getByName("127.0.0.1")}, false);
        assertThrows(SsrfException.class,
                () -> protector.pinningProxySelector()
                        .select(URI.create("https://internal.example/a.txt")));
    }

    @Test
    void pinningSelectorRevalidatesAtConnectTime() {
        // 防重绑定：select 在建立连接前再次执行完整校验，解析恶化即拒绝
        boolean[] flipped = {false};
        SsrfProtector rebinding = new SsrfProtector(host -> {
            if (flipped[0]) {
                return new InetAddress[]{InetAddress.getByName("127.0.0.1")};
            }
            return new InetAddress[]{InetAddress.getByName("1.1.1.1")};
        }, false);
        var selector = rebinding.pinningProxySelector();
        assertEquals(1, selector.select(URI.create("http://rebind.example/a")).size());
        flipped[0] = true;
        assertThrows(SsrfException.class,
                () -> selector.select(URI.create("http://rebind.example/a")));
    }
}