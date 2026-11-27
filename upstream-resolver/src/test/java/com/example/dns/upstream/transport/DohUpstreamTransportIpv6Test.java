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

package com.example.dns.upstream.transport;

import com.example.dns.upstream.UpstreamEndpoint;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * DoH 上游传输的 IPv6 字面量守护（审计 3.1 证据测试）。
 *
 * <p>{@code UpstreamAddressParser} 对 {@code [2606:4700::1111]} 统一输出**无括号**裸主机名，
 * 而 RFC 3986 要求 URI authority 中 IPv6 必须加方括号——若
 * {@code DohUpstreamTransport} 构造期漏加括号，{@code URI.create} 将直接抛
 * {@code IllegalArgumentException}，端点无法建立。本测试锁定该防线：
 * IPv6 字面量构造必须成功，且 authority（调度器/指标节点键，与
 * {@code UpstreamEndpoint.authority()} 同形态）保持无括号裸地址，键拆分唯一、
 * host:port 无歧义（端口恒为最后一个冒号段）。
 */
class DohUpstreamTransportIpv6Test {

    // 测试场景：裸 IPv6 主机（parser 输出形态）构造 DoH 传输不抛异常，URI 括号防线有效
    @Test
    void bareIpv6HostConstructsWithBracketsApplied() {
        UpstreamEndpoint endpoint = UpstreamEndpoint.doh("2606:4700::1111", 443, "/dns-query");
        DohUpstreamTransport transport =
                assertDoesNotThrow(() -> new DohUpstreamTransport(endpoint));
        assertEquals("2606:4700::1111:443/dns-query", transport.authority(),
                "节点键必须与 UpstreamEndpoint.authority() 同形态（裸 IPv6 + 端口）");
    }

    // 测试场景：默认路径与 IPv4/主机名输入行为不变（IPv6 兼容改造零回归）
    @Test
    void defaultPathAndIpv4AuthorityUnchanged() {
        UpstreamEndpoint dohCom = UpstreamEndpoint.doh("doh.pub", 443, null);
        assertEquals("doh.pub:443/dns-query",
                new DohUpstreamTransport(dohCom).authority());
        UpstreamEndpoint v4 = UpstreamEndpoint.doh("1.1.1.1", 443, "/dns-query");
        assertEquals("1.1.1.1:443/dns-query",
                new DohUpstreamTransport(v4).authority());
    }
}
