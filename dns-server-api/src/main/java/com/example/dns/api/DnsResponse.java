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
 */
public record DnsResponse(
        String requestId,
        DnsErrorCode rcode,
        List<ResolvedRecord> answers,
        boolean fromCache,
        String upstreamAddress,
        long elapsedMs,
        boolean authoritative
) {
    public DnsResponse {
        Objects.requireNonNull(requestId, "requestId");
        Objects.requireNonNull(rcode, "rcode");
        answers = answers == null ? List.of() : List.copyOf(answers);
    }

    /** 兼容既有调用点的 6 参构造器：AA=0（非权威）。 */
    public DnsResponse(String requestId, DnsErrorCode rcode, List<ResolvedRecord> answers,
                       boolean fromCache, String upstreamAddress, long elapsedMs) {
        this(requestId, rcode, answers, fromCache, upstreamAddress, elapsedMs, false);
    }

    public static DnsResponse blocked(String requestId) {
        return new DnsResponse(requestId, DnsErrorCode.FILTERED, List.of(), false, null, 0);
    }

    public static DnsResponse error(String requestId, DnsErrorCode code) {
        return new DnsResponse(requestId, code, List.of(), false, null, 0);
    }
}