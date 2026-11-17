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

package com.example.dns.upstream.routing;

import com.example.dns.upstream.UpstreamAddressParser;
import com.example.dns.upstream.UpstreamCandidate;
import com.example.dns.upstream.UpstreamEndpoint;
import com.example.dns.upstream.UpstreamProtocol;
import com.example.dns.upstream.health.UpstreamHealth;
import com.example.dns.upstream.transport.TransportFactory;
import com.example.dns.upstream.transport.UpstreamTransport;

import java.util.Locale;
import java.util.Objects;

/**
 * 域名分流（Split DNS）单条规则：命中的域名直连指定的专属上游。
 *
 * <p>每条规则持有独立的传输通道与独立的 {@link UpstreamHealth} 熔断器，
 * 与默认上游池完全不共享状态；专属上游超时/失败不会污染默认池的熔断计数。</p>
 *
 * <p>upstreamAddress 语法：{@code [scheme://]host[:port][/path]}，scheme ∈ udp/tcp/tls/dot/https/doh
 * （缺省 udp），端口缺省按协议默认（udp/tcp=53、dot=853、doh=443）；
 * DoH 支持 {@code https://doh.pub/dns-query} 这类完整 URL 形式。</p>
 */
public record DomainRoutingRule(
        String domainPattern,
        UpstreamEndpoint endpoint,
        long timeoutMs,
        UpstreamCandidate candidate
) {

    /** 专属上游熔断阈值：连续失败 3 次熔断（与 UpstreamConfig 默认一致）。 */
    public static final int FAILURE_THRESHOLD = 3;
    /** 专属上游熔断冷却时长（毫秒）：10 秒后半开试探。 */
    public static final long COOLDOWN_MS = 10_000;
    /** 独立超时默认值（毫秒）：命中分流且规则未配置 timeoutMs 时生效。 */
    public static final long DEFAULT_TIMEOUT_MS = 2_000;

    public DomainRoutingRule {
        Objects.requireNonNull(domainPattern, "domainPattern");
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(candidate, "candidate");
    }

    /**
     * 从配置语义构建规则：解析 upstreamAddress 并创建专属传输通道与熔断器。
     * 地址无法解析（未知协议前缀/端口越界/域名不可解析）时抛 IllegalArgumentException，
     * 由装配方告警跳过该条目。
     */
    public static DomainRoutingRule of(String domainPattern, String upstreamAddress, long timeoutMs) {
        String pattern = normalizePattern(domainPattern);
        UpstreamEndpoint parsed = parseEndpoint(upstreamAddress);
        long effectiveTimeout = timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
        UpstreamEndpoint endpoint = parsed.withTimeout(effectiveTimeout);
        UpstreamTransport transport = TransportFactory.create(endpoint);
        UpstreamHealth health = new UpstreamHealth(FAILURE_THRESHOLD, COOLDOWN_MS);
        return new DomainRoutingRule(pattern, endpoint, effectiveTimeout,
                new UpstreamCandidate(endpoint, transport, health));
    }

    /** 规范化域名规则：小写、去首尾空白与尾点。 */
    public static String normalizePattern(String raw) {
        String value = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        while (value.endsWith(".")) {
            value = value.substring(0, value.length() - 1);
        }
        return value;
    }

    /**
     * 解析 {@code [scheme://]host[:port][/path]} 为上游端点。
     * 复用 {@link UpstreamAddressParser}：支持 URL 形式、IPv6 方括号与 DoH 路径。
     */
    static UpstreamEndpoint parseEndpoint(String raw) {
        UpstreamAddressParser.Parsed parsed = UpstreamAddressParser.parse(raw);
        String tlsServerName = parsed.protocol() == UpstreamProtocol.DOT ? parsed.host() : null;
        return new UpstreamEndpoint(parsed.host(), parsed.port(), parsed.protocol(), 0, 0,
                parsed.dohPath(), tlsServerName);
    }
}