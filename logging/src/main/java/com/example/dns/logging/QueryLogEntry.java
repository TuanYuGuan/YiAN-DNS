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

package com.example.dns.logging;

import java.util.Objects;

/**
 * 一条 DNS 查询日志：客户端 IP、域名、类型、响应码、耗时、命中规则、传输协议与应答内容。
 * 匹配不到规则时 matchedRule 为空字符串（非 null），便于 JSONL 稳定序列化。
 * protocol/answers 为新增字段（详情抽屉展示用），旧构造器保持兼容。
 */
public record QueryLogEntry(
        long timestampEpochMs,
        String clientAddress,
        String qname,
        String qtype,
        String rcode,
        boolean blocked,
        boolean fromCache,
        String upstream,
        long elapsedMs,
        String matchedRule,
        String protocol,
        String answers,
        String causeType
) {
    public QueryLogEntry {
        Objects.requireNonNull(clientAddress, "clientAddress");
        Objects.requireNonNull(qname, "qname");
        Objects.requireNonNull(qtype, "qtype");
        Objects.requireNonNull(rcode, "rcode");
        if (upstream == null) {
            upstream = "";
        }
        if (matchedRule == null) {
            matchedRule = "";
        }
        if (protocol == null) {
            protocol = "";
        }
        if (answers == null) {
            answers = "";
        }
        if (causeType == null) {
            causeType = "";
        }
        if (elapsedMs < 0) {
            elapsedMs = 0;
        }
    }

    public QueryLogEntry(long timestampEpochMs, String clientAddress, String qname, String qtype,
                         String rcode, boolean blocked, boolean fromCache, String upstream, long elapsedMs,
                         String matchedRule) {
        this(timestampEpochMs, clientAddress, qname, qtype, rcode, blocked, fromCache,
                upstream, elapsedMs, matchedRule, "", "", "");
    }

    public QueryLogEntry(long timestampEpochMs, String clientAddress, String qname, String qtype,
                         String rcode, boolean blocked, boolean fromCache, String upstream, long elapsedMs) {
        this(timestampEpochMs, clientAddress, qname, qtype, rcode, blocked, fromCache,
                upstream, elapsedMs, "", "", "", "");
    }
}