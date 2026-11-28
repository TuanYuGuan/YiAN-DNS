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

package com.example.dns.api;

import java.util.List;
import java.util.Objects;

/**
 * DNS 应答。
 *
 * <p>{@code authoritative} 对应 DNS 头的 AA 位：本地 Zone 权威应答必须为 true，
 * 缓存/上游透传应答为 false。为保持既有调用点兼容，保留 6 参构造器并默认 false。</p>
 *
 * <p>{@code recursionAvailable} 对应 DNS 头的 RA 位（RFC 1034 §6.2 / RFC 1035 §4.1.1）：
 * 表示本服务器是否对该查询提供了递归解析服务。RA 的最终取值不在各产生分支单独决定，
 * 而是由 {@code DnsHandlerPipeline#finish} 在返回客户端前的唯一出口处统一校准：
 * 命中本地 Zone（authoritative=true，含 CNAME 跨界的部分权威）恒为 false；
 * 未命中 Zone 的外部解析按全局 {@code server.recursionEnabled} 决定。
 * 这样无论数据来自实时转发还是缓存复用，编码出口拿到的 RA 位都绝对准确。
 * 为保持既有调用点兼容，保留 7 参构造器并默认 false。</p>
 */
public record DnsResponse(
        String requestId,
        DnsErrorCode rcode,
        List<ResolvedRecord> answers,
        boolean fromCache,
        String upstreamAddress,
        long elapsedMs,
        boolean authoritative,
        boolean recursionAvailable
) {
    public DnsResponse {
        Objects.requireNonNull(requestId, "requestId");
        Objects.requireNonNull(rcode, "rcode");
        answers = answers == null ? List.of() : List.copyOf(answers);
    }

    /** 兼容既有调用点的 7 参构造器：AA 透传，RA=0（由流水线出口校准后改写）。 */
    public DnsResponse(String requestId, DnsErrorCode rcode, List<ResolvedRecord> answers,
                       boolean fromCache, String upstreamAddress, long elapsedMs,
                       boolean authoritative) {
        this(requestId, rcode, answers, fromCache, upstreamAddress, elapsedMs,
                authoritative, false);
    }

    /** 兼容既有调用点的 6 参构造器：AA=0（非权威），RA=0。 */
    public DnsResponse(String requestId, DnsErrorCode rcode, List<ResolvedRecord> answers,
                       boolean fromCache, String upstreamAddress, long elapsedMs) {
        this(requestId, rcode, answers, fromCache, upstreamAddress, elapsedMs, false, false);
    }

    public static DnsResponse blocked(String requestId) {
        return new DnsResponse(requestId, DnsErrorCode.FILTERED, List.of(), false, null, 0);
    }

    public static DnsResponse error(String requestId, DnsErrorCode code) {
        return new DnsResponse(requestId, code, List.of(), false, null, 0);
    }
}