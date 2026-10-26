package com.example.dns.web.dto;

import com.example.dns.logging.QueryLogEntry;

import java.util.List;

/**
 * 查询日志条目 DTO 与列表响应；QueryLogEntry → DTO 映射。
 */
public record QueryLogItemDto(
        long timestampEpochMs,
        String clientAddress,
        String qname,
        String qtype,
        String rcode,
        boolean blocked,
        boolean fromCache,
        String upstream,
        long elapsedMs,
        String matchedRule
) {
    public static QueryLogItemDto from(QueryLogEntry entry) {
        return new QueryLogItemDto(
                entry.timestampEpochMs(), entry.clientAddress(), entry.qname(), entry.qtype(),
                entry.rcode(), entry.blocked(), entry.fromCache(), entry.upstream(),
                entry.elapsedMs(), entry.matchedRule());
    }

    public record QueryLogResponse(int count, List<QueryLogItemDto> items) {
        public QueryLogResponse {
            items = items == null ? List.of() : List.copyOf(items);
        }
    }
}