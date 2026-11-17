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

package com.example.dns.web.controller;

import com.example.dns.logging.QueryLogEntry;
import com.example.dns.logging.QueryLogService;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.QueryLogItemDto;
import com.example.dns.web.dto.QueryStatsDto;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;

/**
 * 查询日志控制器：
 * GET /api/queries?q=&status=&reason=&limit=N —— 最近条目（域名/客户端模糊搜索 + 状态/原因过滤）。
 * GET /api/queries/detail?id=<timestampEpochMs> —— 单条查询详情。
 * GET /api/stats?topN=N —— 24h 统计 + 热门域名。
 * QueryLogService 为 null 时返回空结果（日志未启用）。
 */
public final class QueryLogController {

    private final QueryLogService queryLog;

    public QueryLogController(QueryLogService queryLog) {
        this.queryLog = queryLog;
    }

    public void register(HttpRouter router) {
        router.get("/api/queries", this::queries);
        router.get("/api/queries/detail", this::detail);
        router.get("/api/stats", this::stats);
    }

    private void queries(HttpExchange exchange, Map<String, String> query) throws Exception {
        int limit = clamp(query.getOrDefault("limit", "50"), 50, 1, 1000);
        String keyword = normalize(query.get("q"));
        String status = normalize(query.get("status"));
        String reason = normalize(query.get("reason"));
        Predicate<QueryLogEntry> filter = entry -> {
            if (!keyword.isBlank()) {
                String lower = keyword.toLowerCase(Locale.ROOT);
                boolean matchQname = entry.qname().toLowerCase(Locale.ROOT).contains(lower);
                boolean matchClient = entry.clientAddress().toLowerCase(Locale.ROOT).contains(lower);
                if (!matchQname && !matchClient) {
                    return false;
                }
            }
            if (!status.isBlank() && !matchesStatus(status, entry)) {
                return false;
            }
            return reason.isBlank() || matchesReason(reason, entry);
        };
        List<QueryLogItemDto> items = queryLog == null
                ? List.of()
                : queryLog.recentEntries(limit, filter).stream().map(QueryLogItemDto::from).toList();
        HttpRouter.respondJson(exchange, 200, new QueryLogItemDto.QueryLogResponse(items.size(), items));
    }

    private void detail(HttpExchange exchange, Map<String, String> query) throws Exception {
        long id = parseId(query.get("id"));
        if (id <= 0) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST", "缺少或非法 id 参数"));
            return;
        }
        List<QueryLogEntry> found = queryLog == null
                ? List.of()
                : queryLog.recentEntries(1, entry -> entry.timestampEpochMs() == id);
        if (found.isEmpty()) {
            HttpRouter.respondJson(exchange, 404, ApiError.of("NOT_FOUND", "查询记录不存在: " + id));
            return;
        }
        HttpRouter.respondJson(exchange, 200, QueryLogItemDto.from(found.get(0)));
    }

    private void stats(HttpExchange exchange, Map<String, String> query) throws Exception {
        int topN = clamp(query.getOrDefault("topN", "10"), 10, 1, 100);
        QueryStatsDto dto = queryLog == null
                ? QueryStatsDto.from(nullSafeStats())
                : QueryStatsDto.from(queryLog.statistics(topN));
        HttpRouter.respondJson(exchange, 200, dto);
    }

    private static boolean matchesStatus(String status, QueryLogEntry entry) {
        return "all".equalsIgnoreCase(status) || status.equalsIgnoreCase(QueryLogItemDto.statusOf(entry));
    }

    /** reason 下拉传类别关键词（拦截/缓存/上游/异常/域名不存在），按包含匹配推导后的原因文本。 */
    private static boolean matchesReason(String reason, QueryLogEntry entry) {
        return "all".equalsIgnoreCase(reason)
                || QueryLogItemDto.reasonOf(entry).contains(reason);
    }

    private static long parseId(String raw) {
        try {
            return Long.parseLong(raw == null ? "" : raw.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static String normalize(String raw) {
        return raw == null ? "" : raw.trim();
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