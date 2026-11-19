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

import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.web.dto.HomeHistoryDto;
import com.example.dns.web.dto.PerformanceMetricsDto;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.Map;

/**
 * 首页监控指标接口：
 * <ul>
 *   <li>{@code GET /api/metrics/performance}：第二排质量指标，建议 5 秒刷新；</li>
 *   <li>{@code GET /api/metrics/history}：第一排最近 12 小时曲线，建议 30 秒刷新。</li>
 * </ul>
 */
public final class PerformanceMetricsController {

    private final PerformanceMetrics performanceMetrics;

    public PerformanceMetricsController(PerformanceMetrics performanceMetrics) {
        this.performanceMetrics = performanceMetrics;
    }

    public void register(HttpRouter router) {
        router.get("/api/metrics/performance", this::snapshot);
        router.get("/api/metrics/history", this::history);
    }

    private void snapshot(HttpExchange exchange, Map<String, String> query) throws Exception {
        PerformanceMetricsDto dto = performanceMetrics == null
                ? PerformanceMetricsDto.empty()
                : PerformanceMetricsDto.from(performanceMetrics.snapshot());
        HttpRouter.respondJson(exchange, 200, dto);
    }

    private void history(HttpExchange exchange, Map<String, String> query) throws Exception {
        HomeHistoryDto dto = performanceMetrics == null
                ? HomeHistoryDto.empty()
                : HomeHistoryDto.from(performanceMetrics.snapshotHistory());
        HttpRouter.respondJson(exchange, 200, dto);
    }
}