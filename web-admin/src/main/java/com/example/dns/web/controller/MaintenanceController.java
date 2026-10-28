package com.example.dns.web.controller;

import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 维护控制器：
 * POST /api/maintenance/clear-query-log —— 清空查询日志内存缓冲并删除落盘 JSONL。
 * POST /api/maintenance/clear-stats —— 清零查询统计（小时桶/累计/排行）并重置指标计数器。
 */
public final class MaintenanceController {

    private final QueryLogService queryLog;
    private final MetricsRegistry metrics;

    public MaintenanceController(QueryLogService queryLog, MetricsRegistry metrics) {
        this.queryLog = queryLog;
        this.metrics = metrics;
    }

    public void register(HttpRouter router) {
        router.post("/api/maintenance/clear-query-log", this::clearQueryLog);
        router.post("/api/maintenance/clear-stats", this::clearStats);
    }

    private void clearQueryLog(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (queryLog == null) {
            HttpRouter.respondJson(exchange, 409, error("查询日志未启用"));
            return;
        }
        try {
            queryLog.clearEntries();
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 500, error("清除查询日志失败: " + e.getMessage()));
            return;
        }
        HttpRouter.respondJson(exchange, 200, result("query-log"));
    }

    private void clearStats(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (queryLog != null) {
            queryLog.clearStatistics();
        }
        if (metrics instanceof InMemoryMetricsRegistry inMemory) {
            inMemory.clear();
        }
        HttpRouter.respondJson(exchange, 200, result("stats"));
    }

    private static Map<String, Object> result(String target) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        body.put("target", target);
        body.put("message", "已清除");
        return body;
    }

    private static Map<String, Object> error(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", false);
        body.put("message", message);
        return body;
    }
}