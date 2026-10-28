package com.example.dns.web.dto;

import java.util.List;
import java.util.Map;

/**
 * GET /api/metrics 响应：计数器快照 + 平均延迟 + 实时 QPS + 缓存命中率 +
 * 协议占比 + 上游查询统计 + 查询日志聚合（stats 为 queryStats 别名，兼容前端字段）。
 */
public record MetricsDto(
        Map<String, Long> counters,
        double avgLatencyMs,
        double qps,
        double cacheHitRate,
        long upstreamQueries,
        double upstreamAvgLatencyMs,
        List<ProtocolCountDto> protocols,
        QueryStatsDto queryStats,
        QueryStatsDto stats
) {
    public MetricsDto {
        counters = counters == null ? Map.of() : Map.copyOf(counters);
        protocols = protocols == null ? List.of() : List.copyOf(protocols);
    }

    public record ProtocolCountDto(String name, long value) {
    }
}