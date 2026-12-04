/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web.controller;

import com.example.dns.storage.QueryLogDao;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.TrafficStatsDto;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 流量看板统计端点：{@code GET /api/v1/stats}。
 *
 * <p>单次返回两组数据（前端一次请求完成左右双卡取数）：</p>
 * <ul>
 *   <li>{@code hourlyTraffic}：最近 24 小时的封口小时总解析量
 *       （{@code metrics_hourly_traffic}，升序，含当前开放小时的进行中累计）；</li>
 *   <li>{@code topClients}：最近 24 小时请求量最高的客户端 IP
 *       （{@code query_logs} GROUP BY client_ip，按命中数降序，默认 5 条）。</li>
 * </ul>
 * 与既有 {@code /api/stats}（内存 24h 域名统计，QueryLogController）语义不同，
 * 本端点完全基于 SQLite 落盘数据、重启不丢；SQLite 未启用时 503 STATS_UNAVAILABLE。
 */
public final class TrafficStatsController {

    /** 统计窗口（小时）：需求 24 点口径。 */
    static final long STATS_WINDOW_HOURS = 24L;
    /** 客户端 IP 榜条数：需求 Top5。 */
    static final int TOP_CLIENTS_LIMIT = 5;
    private static final long HOUR_MILLIS = 3_600_000L;

    private final SqlitePersistenceService persistence;

    public TrafficStatsController(SqlitePersistenceService persistence) {
        this.persistence = persistence;
    }

    public void register(HttpRouter router) {
        router.get("/api/v1/stats", this::stats);
    }

    private void stats(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("STATS_UNAVAILABLE", "SQLite 持久化未启用，流量统计不可用"));
            return;
        }
        long nowMs = System.currentTimeMillis();
        long sinceBucket = nowMs / HOUR_MILLIS * HOUR_MILLIS - STATS_WINDOW_HOURS * HOUR_MILLIS;
        long sinceMs = nowMs - STATS_WINDOW_HOURS * HOUR_MILLIS;
        try {
            Map<Long, Long> hourTraffic =
                    persistence.loadHourTrafficSince(sinceBucket);
            List<TrafficStatsDto.HourPoint> hourly = new ArrayList<>();
            for (Map.Entry<Long, Long> entry : hourTraffic.entrySet()) {
                hourly.add(new TrafficStatsDto.HourPoint(entry.getKey(), entry.getValue()));
            }
            List<TrafficStatsDto.ClientTop> topClients = new ArrayList<>();
            for (QueryLogDao.ClientHit hit : persistence.topClientIps(sinceMs, TOP_CLIENTS_LIMIT)) {
                topClients.add(new TrafficStatsDto.ClientTop(hit.clientIp(), hit.hits()));
            }
            HttpRouter.respondJson(exchange, 200, new TrafficStatsDto(hourly, topClients));
        } catch (Exception e) {
            // 异常消息可能含 dataDir 绝对路径，绝不下发前端（信息泄露红线）
            System.err.println("[ERROR] 流量看板统计查询失败: " + e);
            HttpRouter.respondJson(exchange, 500,
                    ApiError.of("INTERNAL_ERROR", e.getClass().getSimpleName()));
        }
    }
}