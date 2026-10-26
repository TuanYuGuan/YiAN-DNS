package com.example.dns.logging;

import java.util.Objects;

/**
 * 一条 DNS 查询日志：客户端 IP、域名、类型、响应码、耗时、命中规则等。
 * 匹配不到规则时 matchedRule 为空字符串（非 null），便于 JSONL 稳定序列化。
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
        String matchedRule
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
        if (elapsedMs < 0) {
            elapsedMs = 0;
        }
    }

    public QueryLogEntry(long timestampEpochMs, String clientAddress, String qname, String qtype,
                         String rcode, boolean blocked, boolean fromCache, String upstream, long elapsedMs) {
        this(timestampEpochMs, clientAddress, qname, qtype, rcode, blocked, fromCache, upstream, elapsedMs, "");
    }
}