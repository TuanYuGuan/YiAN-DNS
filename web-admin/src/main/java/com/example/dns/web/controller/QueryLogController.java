package com.example.dns.web.controller;

import com.example.dns.logging.QueryLogEntry;
import com.example.dns.logging.QueryLogService;
import com.example.dns.web.dto.QueryLogItemDto;
import com.example.dns.web.dto.QueryStatsDto;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.List;
import java.util.Map;

/**
 * 查询日志控制器：GET /api/queries?limit=N（最近条目）、GET /api/stats?topN=N（24h 统计+热门域名）。
 * QueryLogService 为 null 时返回空结果（日志未启用）。
 */
public final class QueryLogController {

    private final QueryLogService queryLog;

    public QueryLogController(QueryLogService queryLog) {
        this.queryLog = queryLog;
    }

    public void register(HttpRouter router) {
        router.get("/api/queries", this::queries);
        router.get("/api/stats", this::stats);
    }

    private void queries(HttpExchange exchange, Map<String, String> query) throws Exception {
        int limit = clamp(query.getOrDefault("limit", "50"), 50, 1, 1000);
        List<QueryLogItemDto> items = queryLog == null
                ? List.of()
                : queryLog.recentEntries(limit).stream().map(QueryLogItemDto::from).toList();
        HttpRouter.respondJson(exchange, 200, new QueryLogItemDto.QueryLogResponse(items.size(), items));
    }

    private void stats(HttpExchange exchange, Map<String, String> query) throws Exception {
        int topN = clamp(query.getOrDefault("topN", "10"), 10, 1, 100);
        QueryStatsDto dto = queryLog == null
                ? QueryStatsDto.from(nullSafeStats())
                : QueryStatsDto.from(queryLog.statistics(topN));
        HttpRouter.respondJson(exchange, 200, dto);
    }

    private static com.example.dns.logging.QueryLogStats nullSafeStats() {
        return new com.example.dns.logging.QueryLogStats(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, List.of());
    }

    private static int clamp(String raw, int fallback, int min, int max) {
        try {
            return Math.max(min, Math.min(max, Integer.parseInt(raw.trim())));
        } catch (RuntimeException e) {
            return fallback;
        }
    }
}