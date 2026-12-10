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

package com.example.dns.upstream;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * 上游地址解析：覆盖 URL 形式（DoH/DoT）、IPv6、默认端口与非法输入。
 * 重点回归「https://doh.pub/dns-query 被当成主机名导致启动失败」的缺陷。
 */
class UpstreamAddressParserTest {

    @Test
    void DoH完整URL解析出主机端口与路径() {
        UpstreamAddressParser.Parsed parsed =
                UpstreamAddressParser.parse("https://doh.pub/dns-query", UpstreamProtocol.DOH);
        assertEquals("doh.pub", parsed.host());
        assertEquals(443, parsed.port());
        assertEquals("/dns-query", parsed.dohPath());
        assertEquals(UpstreamProtocol.DOH, parsed.protocol());
    }

    @Test
    void DoH完整URL保留自定义端口与查询串() {
        UpstreamAddressParser.Parsed parsed = UpstreamAddressParser.parse(
                "https://dns.google:8443/resolve?dns=abc", UpstreamProtocol.DOH);
        assertEquals("dns.google", parsed.host());
        assertEquals(8443, parsed.port());
        assertEquals("/resolve?dns=abc", parsed.dohPath());
    }

    @Test
    void DoH无路径时交给端点补默认路径() {
        UpstreamAddressParser.Parsed bare =
                UpstreamAddressParser.parse("https://doh.pub", UpstreamProtocol.DOH);
        assertNull(bare.dohPath());
        assertEquals(UpstreamEndpoint.DEFAULT_DOH_PATH,
                new UpstreamEndpoint(bare.host(), bare.port(), UpstreamProtocol.DOH,
                        0, 0, bare.dohPath(), null).dohPath());

        UpstreamAddressParser.Parsed unschemed =
                UpstreamAddressParser.parse("doh.pub", UpstreamProtocol.DOH);
        assertEquals("doh.pub", unschemed.host());
        assertEquals(443, unschemed.port());
        assertNull(unschemed.dohPath());
    }

    @Test
    void DoH也接受无前缀路径与doh前缀() {
        UpstreamAddressParser.Parsed noScheme =
                UpstreamAddressParser.parse("doh.pub/dns-query", UpstreamProtocol.DOH);
        assertEquals("doh.pub", noScheme.host());
        assertEquals(443, noScheme.port());
        assertEquals("/dns-query", noScheme.dohPath());

        UpstreamAddressParser.Parsed dohScheme =
                UpstreamAddressParser.parse("doh://doh.pub/dns-query", UpstreamProtocol.DOH);
        assertEquals("/dns-query", dohScheme.dohPath());
    }

    @Test
    void DoT接受tls与dot前缀() {
        UpstreamAddressParser.Parsed tls =
                UpstreamAddressParser.parse("tls://dot.pub", UpstreamProtocol.DOT);
        assertEquals("dot.pub", tls.host());
        assertEquals(853, tls.port());
        assertNull(tls.dohPath());

        UpstreamAddressParser.Parsed dot =
                UpstreamAddressParser.parse("dot://1.1.1.1:8853", UpstreamProtocol.DOT);
        assertEquals("1.1.1.1", dot.host());
        assertEquals(8853, dot.port());

        UpstreamAddressParser.Parsed plain =
                UpstreamAddressParser.parse("dot.pub:853", UpstreamProtocol.DOT);
        assertEquals("dot.pub", plain.host());
        assertEquals(853, plain.port());
    }

    @Test
    void UDP与TCP兼容原有hostPort写法() {
        UpstreamAddressParser.Parsed udp =
                UpstreamAddressParser.parse("udp://119.29.29.29:5353", UpstreamProtocol.UDP);
        assertEquals("119.29.29.29", udp.host());
        assertEquals(5353, udp.port());

        UpstreamAddressParser.Parsed plain =
                UpstreamAddressParser.parse("223.5.5.5", UpstreamProtocol.TCP);
        assertEquals("223.5.5.5", plain.host());
        assertEquals(53, plain.port());
    }

    @Test
    void IPv6方括号与裸地址均解析为不含括号的主机名() {
        UpstreamAddressParser.Parsed bracketed =
                UpstreamAddressParser.parse("[2606:4700::1111]:853", UpstreamProtocol.DOT);
        assertEquals("2606:4700::1111", bracketed.host());
        assertEquals(853, bracketed.port());

        UpstreamAddressParser.Parsed bare =
                UpstreamAddressParser.parse("2001:db8::1", UpstreamProtocol.UDP);
        assertEquals("2001:db8::1", bare.host());
        assertEquals(53, bare.port());

        UpstreamAddressParser.Parsed doh =
                UpstreamAddressParser.parse("https://[2606:4700::1111]/dns-query",
                        UpstreamProtocol.DOH);
        assertEquals("2606:4700::1111", doh.host());
        assertEquals("/dns-query", doh.dohPath());
    }

    @Test
    void 不指定配置协议时按地址前缀推导() {
        assertEquals(UpstreamProtocol.DOH, UpstreamAddressParser.parse("https://doh.pub/dns-query")
                .protocol());
        assertEquals(UpstreamProtocol.DOT, UpstreamAddressParser.parse("tls://dot.pub").protocol());
        assertEquals(UpstreamProtocol.TCP, UpstreamAddressParser.parse("tcp://1.1.1.1:53").protocol());
        assertEquals(UpstreamProtocol.UDP, UpstreamAddressParser.parse("1.1.1.1:53").protocol());
    }

    @Test
    void 前缀与配置协议不一致时直接报错() {
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("https://doh.pub/dns-query", UpstreamProtocol.UDP));
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("udp://1.1.1.1:53", UpstreamProtocol.DOH));
    }

    @Test
    void DoH不接受http前缀() {
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("http://doh.pub/dns-query", UpstreamProtocol.DOH));
    }

    @Test
    void 非DoH协议不接受路径() {
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("tls://dot.pub/dns-query", UpstreamProtocol.DOT));
    }

    @Test
    void YiANLink前缀与默认端口6833() {
        UpstreamAddressParser.Parsed full =
                UpstreamAddressParser.parse("yianlink://192.0.2.5:6833", UpstreamProtocol.YIANLINK);
        assertEquals("192.0.2.5", full.host());
        assertEquals(6833, full.port());
        assertNull(full.dohPath());

        UpstreamAddressParser.Parsed defaulted =
                UpstreamAddressParser.parse("yianlink://gw.example.com", UpstreamProtocol.YIANLINK);
        assertEquals("gw.example.com", defaulted.host());
        assertEquals(6833, defaulted.port());

        UpstreamAddressParser.Parsed bare =
                UpstreamAddressParser.parse("192.0.2.5:16833", UpstreamProtocol.YIANLINK);
        assertEquals("192.0.2.5", bare.host());
        assertEquals(16833, bare.port());

        // 无协议参数时按前缀推导（域名分流等地址自带协议的场景口径）
        assertEquals(UpstreamProtocol.YIANLINK,
                UpstreamAddressParser.parse("yianlink://gw.local:6833").protocol());
    }

    @Test
    void YiANLink前缀与协议不匹配或携带路径报错() {
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("yianlink://gw.local", UpstreamProtocol.UDP));
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("udp://gw.local", UpstreamProtocol.YIANLINK));
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("yianlink://gw.local/path", UpstreamProtocol.YIANLINK));
    }

    @Test
    void 非法地址与端口给出明确错误() {
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("", UpstreamProtocol.UDP));
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("https://", UpstreamProtocol.DOH));
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("1.1.1.1:0", UpstreamProtocol.UDP));
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("1.1.1.1:70000", UpstreamProtocol.UDP));
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("1.1.1.1:abc", UpstreamProtocol.UDP));
        assertThrows(IllegalArgumentException.class, () ->
                UpstreamAddressParser.parse("quic://1.1.1.1:53", UpstreamProtocol.UDP));
    }
}