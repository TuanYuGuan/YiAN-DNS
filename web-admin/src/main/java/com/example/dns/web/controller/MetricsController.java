package com.example.dns.web.controller;

import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.web.dto.MetricsDto;
import com.example.dns.web.dto.QueryStatsDto;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 指标控制器：GET /api/metrics——计数器快照 + 平均延迟 + 24h 查询统计。
 */
public final class MetricsController {

    private static final List<String> KNOWN_COUNTERS = List.of(
            "dns.query.total", "dns.query.blocked", "dns.query.rewritten",
            "dns.query.cache.hit", "dns.query.dropped", "dns.query.filter.allow",
            "dns.query.filter.respond", "dns.response.dropped");

    private final MetricsRegistry metrics;
    private final QueryLogService queryLog;

    public MetricsController(MetricsRegistry metrics, QueryLogService queryLog) {
        this.metrics = metrics;
        this.queryLog = queryLog;
    }

    public void register(HttpRouter router) {
        router.get("/api/metrics", this::metrics);
    }

    private void metrics(HttpExchange exchange, Map<String, String> query) throws Exception {
        Map<String, Long> counters = new LinkedHashMap<>();
        for (String name : KNOWN_COUNTERS) {
            counters.put(name, metrics.getCounterValue(name));
        }
        double avgLatency = metrics instanceof InMemoryMetricsRegistry inMemory
                ? inMemory.averageLatency("dns.query.latency") : 0.0;
        QueryStatsDto stats = queryLog == null
                ? QueryStatsDto.from(new com.example.dns.logging.QueryLogStats(
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, List.of()))
                : QueryStatsDto.from(queryLog.statistics(10));
        HttpRouter.respondJson(exchange, 200, new MetricsDto(counters, avgLatency, stats));
    }
}