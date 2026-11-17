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

package com.example.dns.web.dto;

import com.example.dns.logging.QueryLogEntry;

import java.util.List;

/**
 * 查询日志条目 DTO 与列表响应；QueryLogEntry → DTO 映射。
 * status/reason 为展示层推导字段，不写入日志文件：
 * - status：blocked→BLOCKED；NOERROR/NXDOMAIN→PROCESSED；其余→ERROR。
 * - reason：拦截规则文本 / 缓存命中 / 上游解析 / 上游异常 / 域名不存在 / 本地应答。
 */
public record QueryLogItemDto(
        long id,
        long timestampEpochMs,
        String clientAddress,
        String clientName,
        String qname,
        String qtype,
        String protocol,
        String status,
        String reason,
        String rcode,
        boolean blocked,
        boolean fromCache,
        String upstream,
        long elapsedMs,
        String answers,
        String matchedRule
) {
    public static QueryLogItemDto from(QueryLogEntry entry) {
        return new QueryLogItemDto(
                entry.timestampEpochMs(),
                entry.timestampEpochMs(),
                entry.clientAddress(),
                entry.clientAddress(),
                entry.qname(),
                entry.qtype(),
                entry.protocol(),
                statusOf(entry),
                reasonOf(entry),
                entry.rcode(),
                entry.blocked(),
                entry.fromCache(),
                entry.upstream(),
                entry.elapsedMs(),
                entry.answers(),
                entry.matchedRule());
    }

    public static String statusOf(QueryLogEntry entry) {
        if (entry.blocked()) {
            return "BLOCKED";
        }
        return switch (entry.rcode()) {
            case "NOERROR", "NXDOMAIN" -> "PROCESSED";
            default -> "ERROR";
        };
    }

    public static String reasonOf(QueryLogEntry entry) {
        if (entry.blocked()) {
            return entry.matchedRule().isBlank()
                    ? "命中拦截规则"
                    : "命中拦截规则 " + entry.matchedRule();
        }
        if (entry.fromCache()) {
            return "缓存命中";
        }
        return switch (entry.rcode()) {
            case "NXDOMAIN" -> "域名不存在";
            case "SERVFAIL", "UPSTREAM_TIMEOUT", "UPSTREAM_FAILURE" -> "上游异常 " + entry.rcode();
            case "REFUSED" -> "上游拒绝";
            case "FORMERR", "NOTIMP", "CACHE_ERROR", "INTERNAL_ERROR", "ERROR" -> "解析异常 " + entry.rcode();
            default -> entry.upstream().isBlank() ? "本地应答" : "上游解析";
        };
    }

    public record QueryLogResponse(int count, List<QueryLogItemDto> items) {
        public QueryLogResponse {
            items = items == null ? List.of() : List.copyOf(items);
        }
    }
}