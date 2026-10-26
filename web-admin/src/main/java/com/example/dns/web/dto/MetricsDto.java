package com.example.dns.web.dto;

import java.util.Map;

/**
 * GET /api/metrics 响应：计数器快照 + 平均延迟 + 查询统计。
 */
public record MetricsDto(
        Map<String, Long> counters,
        double avgLatencyMs,
        QueryStatsDto queryStats
) {
    public MetricsDto {
        counters = counters == null ? Map.of() : Map.copyOf(counters);
    }
}