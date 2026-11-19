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

package com.example.dns.config;

import org.junit.jupiter.api.Test;

import java.net.Inet4Address;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * 域名分流配置校验：格式校验 + 环路防护（指定上游不得指向本网关自身监听地址）。
 */
class DomainRoutingConfigTest {

    private static DnsConfig config(List<DnsConfig.DomainRoutingEntry> routing) {
        return new DnsConfig(DnsConfig.ServerConfig.defaults(), DnsConfig.StorageConfig.defaults(),
                List.of(new DnsConfig.UpstreamEntry("223.5.5.5", "UDP")),
                UpstreamPolicy.defaults(),
                DnsConfig.FilterConfig.defaults(), DnsConfig.CacheConfig.defaults(),
                DnsConfig.LoggingConfig.defaults(), DnsConfig.WebConfig.defaults(),
                YiANLinkConfig.defaults(), Map.of(), routing);
    }

    private static DnsConfig config(DnsConfig.ServerConfig server,
                                    List<DnsConfig.DomainRoutingEntry> routing) {
        return new DnsConfig(server, DnsConfig.StorageConfig.defaults(),
                List.of(new DnsConfig.UpstreamEntry("223.5.5.5", "UDP")),
                UpstreamPolicy.defaults(),
                DnsConfig.FilterConfig.defaults(), DnsConfig.CacheConfig.defaults(),
                DnsConfig.LoggingConfig.defaults(), DnsConfig.WebConfig.defaults(),
                YiANLinkConfig.defaults(), Map.of(), routing);
    }

    private static List<ConfigError> validate(DnsConfig config) {
        return config.validate();
    }

    private static boolean hasError(List<ConfigError> errors, String pathPrefix, String keyword) {
        return errors.stream().anyMatch(e -> e.path().startsWith(pathPrefix)
                && e.message().contains(keyword));
    }

    // ===== 环路防护（红线3：防自杀） =====

    @Test
    void 回环地址指向DNS监听端口被拦截() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "127.0.0.1:53", 0))));
        assertTrue(hasError(errors, "domainRouting[0].upstreamAddress", "本网关"),
                "127.0.0.1:53 指向本网关 UDP 监听，必须拦截: " + errors);
    }

    @Test
    void localhost指向DNS监听端口被拦截() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "localhost:53", 0))));
        assertTrue(hasError(errors, "domainRouting[0].upstreamAddress", "本网关"));
    }

    @Test
    void 通配地址0_0_0_0指向DNS监听端口被拦截() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("*.a.com", "0.0.0.0:53", 0))));
        assertTrue(hasError(errors, "domainRouting[0].upstreamAddress", "本网关"));
    }

    @Test
    void IPv6回环指向DNS监听端口被拦截() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "[::1]:53", 0))));
        assertTrue(hasError(errors, "domainRouting[0].upstreamAddress", "本网关"));
    }

    @Test
    void TCP监听端口同样纳入环路判断() {
        // tcpPort 与 udpPort 同为 53（默认配置），TCP 协议指向 53 也构成环路
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "tcp://127.0.0.1:53", 0))));
        assertTrue(hasError(errors, "domainRouting[0].upstreamAddress", "本网关"));
    }

    @Test
    void 本机网卡地址指向DNS监听端口被拦截() {
        String nicAddress = firstSiteLocalIpv4();
        assumeTrue(nicAddress != null, "测试环境无非回环网卡地址，跳过");
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", nicAddress + ":53", 0))));
        assertTrue(hasError(errors, "domainRouting[0].upstreamAddress", "本网关"),
                "本机网卡地址 " + nicAddress + ":53 必须拦截: " + errors);
    }

    @Test
    void YiANLink监听端口同样纳入环路判断() {
        DnsConfig.ServerConfig server = new DnsConfig.ServerConfig("0.0.0.0", 5300, 0, 0);
        DnsConfig config = new DnsConfig(server, DnsConfig.StorageConfig.defaults(),
                List.of(new DnsConfig.UpstreamEntry("223.5.5.5", "UDP")),
                UpstreamPolicy.defaults(),
                DnsConfig.FilterConfig.defaults(), DnsConfig.CacheConfig.defaults(),
                DnsConfig.LoggingConfig.defaults(), DnsConfig.WebConfig.defaults(),
                new YiANLinkConfig(true, 6833, base64Psk()), Map.of(),
                List.of(new DnsConfig.DomainRoutingEntry("www.a.com", "127.0.0.1:6833", 0)));
        assertTrue(hasError(config.validate(), "domainRouting[0].upstreamAddress", "本网关"),
                "指向 YiAN-Link 监听端口同样构成环路: " + config.validate());
    }

    @Test
    void 回环地址指向非DNS端口放行() {
        // 127.0.0.1:5353 不在监听端口集合内，不构成环路
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "127.0.0.1:5353", 0))));
        assertFalse(hasError(errors, "domainRouting[0]", "本网关"), "非监听端口不构成环路");
    }

    // ===== 合法配置放行 =====

    @Test
    void 外部上游地址放行() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "8.8.8.8:53", 0),
                new DnsConfig.DomainRoutingEntry("*.b.com", "udp://1.2.3.4:5353", 0),
                new DnsConfig.DomainRoutingEntry("secure.c.com", "dot://dns.google", 0))));
        assertEquals(List.of(), errors, "合法外部上游不应报错: " + errors);
    }

    @Test
    void 空规则列表放行() {
        assertEquals(List.of(), validate(config(List.of())));
    }

    // ===== 格式校验 =====

    @Test
    void 非法域名规则被拦截() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("*.b", "8.8.8.8", 0))));
        assertTrue(hasError(errors, "domainRouting[0].domainPattern", "父域"),
                "*. 通配符必须携带合法父域: " + errors);

        errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("bad_.com", "8.8.8.8", 0))));
        assertTrue(hasError(errors, "domainRouting[0].domainPattern", "非法"));

        errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("", "8.8.8.8", 0))));
        assertTrue(hasError(errors, "domainRouting[0].domainPattern", "不能为空"));
    }

    @Test
    void 重复域名规则被拦截() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "8.8.8.8", 0),
                new DnsConfig.DomainRoutingEntry("www.a.com", "9.9.9.9", 0))));
        assertTrue(hasError(errors, "domainRouting[1].domainPattern", "重复"));
    }

    @Test
    void 非法上游地址被拦截() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "ftp://8.8.8.8", 0))));
        assertTrue(hasError(errors, "domainRouting[0].upstreamAddress", "非法"));

        errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "8.8.8.8:99999", 0))));
        assertTrue(hasError(errors, "domainRouting[0].upstreamAddress", "非法"));
    }

    @Test
    void 裸IPv6地址缺省端口53放行() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "2a10:50c0:c000::2a67:4663", 0))));
        assertFalse(hasError(errors, "domainRouting[0].upstreamAddress", "非法"),
                "裸 IPv6（多冒号、:: 压缩）缺省端口 53 必须放行: " + errors);
    }

    @Test
    void 裸IPv4地址与全部协议前缀均放行() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "45.90.28.75", 0),
                new DnsConfig.DomainRoutingEntry("www.b.com", "udp://45.90.29.75", 0),
                new DnsConfig.DomainRoutingEntry("www.c.com", "tcp://45.90.30.75", 0),
                new DnsConfig.DomainRoutingEntry("www.d.com", "dot://45.90.31.75", 0),
                new DnsConfig.DomainRoutingEntry("www.e.com", "doh://45.90.32.75", 0))));
        for (int i = 0; i < 5; i++) {
            assertFalse(hasError(errors, "domainRouting[" + i + "].upstreamAddress", "非法"),
                    "裸 IPv4 与全部协议前缀（缺省端口）必须放行: " + errors);
        }
    }

    @Test
    void 括号IPv6带端口与无端口均放行() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "[2a10:50c0:c000::2a67:4663]:853", 0),
                new DnsConfig.DomainRoutingEntry("www.b.com", "[2001:db8::1]", 0))));
        assertFalse(hasError(errors, "domainRouting[0].upstreamAddress", "非法"),
                "括号 IPv6 带端口必须放行: " + errors);
        assertFalse(hasError(errors, "domainRouting[1].upstreamAddress", "非法"),
                "括号 IPv6 无端口（缺省 53）必须放行: " + errors);
    }

    @Test
    void 协议前缀加IPv6括号放行() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "udp://[2001:db8::1]:5353", 0))));
        assertFalse(hasError(errors, "domainRouting[0].upstreamAddress", "非法"), errors.toString());
    }

    @Test
    void tls与https前缀及DoH路径放行() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "tls://dot.pub", 0),
                new DnsConfig.DomainRoutingEntry("www.b.com", "tls://dot.pub:853", 0),
                new DnsConfig.DomainRoutingEntry("www.c.com", "https://doh.pub/dns-query", 0),
                new DnsConfig.DomainRoutingEntry("www.d.com", "doh://doh.pub/resolve?dns=abc", 0))));
        for (int i = 0; i < 4; i++) {
            assertFalse(hasError(errors, "domainRouting[" + i + "].upstreamAddress", "非法"),
                    "tls/https 前缀与 DoH 路径写法（与运行期 UpstreamAddressParser 契约一致）必须放行: " + errors);
        }
    }

    @Test
    void userinfo剥离与非DoH路径拦截() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "udp://user@1.1.1.1:53", 0))));
        assertFalse(hasError(errors, "domainRouting[0].upstreamAddress", "非法"),
                "userinfo 应剥离后按主机校验: " + errors);

        errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "udp://1.1.1.1/dns-query", 0),
                new DnsConfig.DomainRoutingEntry("www.b.com", "http://doh.pub", 0))));
        assertTrue(hasError(errors, "domainRouting[0].upstreamAddress", "非法"),
                "非 DoH 上游携带路径必须拦截");
        assertTrue(hasError(errors, "domainRouting[1].upstreamAddress", "非法"),
                "DoH 上游必须使用 https://（http 前缀拒绝，与运行期契约一致）");
    }

    @Test
    void 畸形IPv6地址被拦截() {
        List<ConfigError> errors = validate(config(List.of(
                new DnsConfig.DomainRoutingEntry("www.a.com", "2a10:::4663", 0))));
        assertTrue(hasError(errors, "domainRouting[0].upstreamAddress", "非法"));
    }

    @Test
    void 条目规范化大小写与尾点() {
        DnsConfig.DomainRoutingEntry entry =
                new DnsConfig.DomainRoutingEntry("  WWW.A.COM.  ", " 8.8.8.8:53 ", -100);
        assertEquals("www.a.com", entry.domainPattern());
        assertEquals("8.8.8.8:53", entry.upstreamAddress());
        assertEquals(0, entry.timeoutMs(), "负超时归一化为默认（0）");
    }

    // ===== ConfigMapping：YAML 树 → DnsConfig =====

    @Test
    void 配置树映射domainRouting列表() {
        Map<String, Object> tree = Map.of("domainRouting", List.of(
                Map.of("domainPattern", "www.a.com", "upstreamAddress", "8.8.8.8:53"),
                Map.of("domainPattern", "*.b.com", "upstreamAddress", "udp://1.2.3.4:5353",
                        "timeoutMs", "1500")));
        ConfigNode node = ConfigNode.of(tree);
        DnsConfig mapped = ConfigMapping.toDnsConfig(node, DnsConfig.defaults());
        assertEquals(2, mapped.domainRouting().size());
        assertEquals("www.a.com", mapped.domainRouting().get(0).domainPattern());
        assertEquals("8.8.8.8:53", mapped.domainRouting().get(0).upstreamAddress());
        assertEquals(0, mapped.domainRouting().get(0).timeoutMs());
        assertEquals("*.b.com", mapped.domainRouting().get(1).domainPattern());
        assertEquals("udp://1.2.3.4:5353", mapped.domainRouting().get(1).upstreamAddress());
        assertEquals(1500, mapped.domainRouting().get(1).timeoutMs(), "字符串数字宽容转换");
    }

    @Test
    void 缺失domainRouting段映射为空列表() {
        DnsConfig mapped = ConfigMapping.toDnsConfig(ConfigNode.of(Map.of()),
                DnsConfig.defaults());
        assertEquals(List.of(), mapped.domainRouting());
    }

    private static String firstSiteLocalIpv4() {
        try {
            Enumeration<NetworkInterface> nifs = NetworkInterface.getNetworkInterfaces();
            List<String> found = new ArrayList<>();
            while (nifs.hasMoreElements()) {
                Enumeration<java.net.InetAddress> addresses = nifs.nextElement().getInetAddresses();
                while (addresses.hasMoreElements()) {
                    java.net.InetAddress address = addresses.nextElement();
                    if (address instanceof Inet4Address && !address.isLoopbackAddress()
                            && address.isSiteLocalAddress()) {
                        found.add(address.getHostAddress());
                    }
                }
            }
            return found.isEmpty() ? null : found.getFirst();
        } catch (Exception e) {
            return null;
        }
    }

    private static String base64Psk() {
        byte[] key = new byte[32];
        return java.util.Base64.getEncoder().encodeToString(key);
    }
}