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

package com.example.dns.core.response;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.api.ResolvedRecord;

import java.util.List;

/**
 * 标准响应与记录构造工厂：NOERROR / NXDOMAIN / REFUSED / FORMERR，
 * 以及 CNAME / A / AAAA 记录。
 */
public final class ResponseFactory {

    private ResponseFactory() {
    }

    public static DnsResponse noerror(String requestId, ResolvedRecord... records) {
        return new DnsResponse(requestId, DnsErrorCode.NOERROR, List.of(records), false, null, 0);
    }

    public static DnsResponse nxdomain(String requestId) {
        return new DnsResponse(requestId, DnsErrorCode.NXDOMAIN, List.of(), false, null, 0);
    }

    public static DnsResponse refused(String requestId) {
        return new DnsResponse(requestId, DnsErrorCode.REFUSED, List.of(), false, null, 0);
    }

    public static DnsResponse formerr(String requestId) {
        return new DnsResponse(requestId, DnsErrorCode.FORMERR, List.of(), false, null, 0);
    }

    public static ResolvedRecord a(String owner, int ttl, String ipv4) {
        return new ResolvedRecord(owner, RecordType.A, ttl, ipv4);
    }

    public static ResolvedRecord aaaa(String owner, int ttl, String ipv6) {
        return new ResolvedRecord(owner, RecordType.AAAA, ttl, ipv6);
    }

    public static ResolvedRecord cname(String owner, int ttl, String target) {
        return new ResolvedRecord(owner, RecordType.CNAME, ttl, target);
    }
}