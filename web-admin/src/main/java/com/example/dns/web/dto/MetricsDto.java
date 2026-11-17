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
        QueryStatsDto stats,
        List<UpstreamStatDto> upstreams
) {
    public MetricsDto {
        counters = counters == null ? Map.of() : Map.copyOf(counters);
        protocols = protocols == null ? List.of() : List.copyOf(protocols);
        upstreams = upstreams == null ? List.of() : List.copyOf(upstreams);
    }

    public record ProtocolCountDto(String name, long value) {
    }

    /**
     * 单个上游服务器统计：server 形如 host:port；
     * queries 为实际尝试次数（含失败与重试），failures 为未取得可用应答的尝试次数，
     * avgLatencyMs 为成功应答的平均耗时——从未成功过时返回 -1（区别于“平均 0ms”）。
     */
    public record UpstreamStatDto(String server, long queries, long failures, double avgLatencyMs) {
    }
}