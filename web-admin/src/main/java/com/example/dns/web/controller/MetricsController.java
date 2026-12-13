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

import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.web.dto.MetricsDto;
import com.example.dns.web.dto.QueryStatsDto;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 指标控制器：GET /api/metrics——计数器快照 + 平均延迟 + 实时 QPS + 缓存命中率 +
 * 协议占比（dns.protocol{XXX}） + 上游查询次数/时延 + 24h 查询统计。
 */
public final class MetricsController {

    private static final List<String> KNOWN_COUNTERS = List.of(
            "dns.query.total", "dns.query.blocked", "dns.query.rewritten",
            "dns.query.cache.hit", "dns.query.dropped", "dns.query.filter.allow",
            "dns.query.filter.respond", "dns.response.dropped",
            "dns.upstream.queries", "dns.upstream.failures",
            // 审计 VIP 队列累计丢弃数：等保合规指标，>0 即应触发 Prometheus 告警
            //（由 AuditLogService 丢弃回调经 dns-proxy 装配桥接到 MetricsRegistry）
            "dns.audit.dropped_total",
            // 连接准入闸门（Slowloris/连接耗尽防御）：拒绝与强杀累计，
            // dns.connections.active 为 gauge 型瞬时值，从 ConnectionsTracker 读出后并入 counters
            "dns.connections.rejected", "dns.connections.slowloris_killed",
            // AI 模型热更新累计成功/失败（由 dns-proxy 的 AiModelUpdater 埋点）
            "ai.model.update.success", "ai.model.update.failed",
            // AI 链拦截：DGA 概率拦截（总拦截口径仍在 dns.query.blocked，这里逐项审计）
            "dns.query.ai.blocked",
            // 阶段二受信路由命中（域名分流 Split DNS）：直连指定上游、跳过 AI 检测
            "dns.query.routing.hit");

    private static final List<ProtocolCounter> PROTOCOLS = List.of(
            new ProtocolCounter("UDP", "UDP"),
            new ProtocolCounter("TCP", "TCP"),
            new ProtocolCounter("DoT", "DoT"),
            new ProtocolCounter("DoH", "DoH"),
            new ProtocolCounter("DoQ", "DoQ"),
            new ProtocolCounter("YiANLink", "YIANLINK"));

    private record ProtocolCounter(String label, String metricKey) {
    }

    private final MetricsRegistry metrics;
    private final QueryLogService queryLog;
    /** 各协议活跃连接追踪（TCP/DoT/DoH open/close 成对）；null 时 active 恒 0。 */
    private final com.example.dns.metrics.ConnectionsTracker connections;

    public MetricsController(MetricsRegistry metrics, QueryLogService queryLog) {
        this(metrics, queryLog, null);
    }

    public MetricsController(MetricsRegistry metrics, QueryLogService queryLog,
                             com.example.dns.metrics.ConnectionsTracker connections) {
        this.metrics = metrics;
        this.queryLog = queryLog;
        this.connections = connections;
    }

    public void register(HttpRouter router) {
        router.get("/api/metrics", this::metrics);
    }

    private void metrics(HttpExchange exchange, Map<String, String> query) throws Exception {
        Map<String, Long> counters = new LinkedHashMap<>();
        for (String name : KNOWN_COUNTERS) {
            counters.put(name, metrics.getCounterValue(name));
        }
        // dns.connections.active 是 gauge 型瞬时值（当前活跃连接总数），
        // 从 ConnectionsTracker 读出后并入 counters 快照统一下发
        counters.put("dns.connections.active",
                connections == null ? 0L : connections.totalActive());
        double avgLatency = 0.0;
        double qps = 0.0;
        double upstreamAvgLatencyMs = 0.0;
        List<MetricsDto.UpstreamStatDto> upstreams = List.of();
        if (metrics instanceof InMemoryMetricsRegistry inMemory) {
            avgLatency = inMemory.averageLatency("dns.query.latency");
            qps = inMemory.currentQps();
            upstreamAvgLatencyMs = inMemory.averageLatency("dns.upstream.latency");
            String prefix = "dns.upstream.queries{";
            upstreams = inMemory.counterNames().stream()
                    .filter(name -> name.startsWith(prefix) && name.endsWith("}"))
                    .map(name -> {
                        String server = name.substring(prefix.length(), name.length() - 1);
                        String latencyKey = "dns.upstream.latency{" + server + "}";
                        long samples = inMemory.latencySampleCount(latencyKey);
                        return new MetricsDto.UpstreamStatDto(
                                server,
                                metrics.getCounterValue(name),
                                metrics.getCounterValue("dns.upstream.failures{" + server + "}"),
                                samples == 0 ? -1.0 : inMemory.averageLatency(latencyKey));
                    })
                    .sorted(Comparator.comparingLong(MetricsDto.UpstreamStatDto::queries).reversed()
                            .thenComparing(MetricsDto.UpstreamStatDto::server))
                    .toList();
        }
        long cacheHits = counters.getOrDefault("dns.query.cache.hit", 0L);
        long queryTotal = counters.getOrDefault("dns.query.total", 0L);
        double cacheHitRate = queryTotal == 0 ? 0.0 : (double) cacheHits / queryTotal;

        List<MetricsDto.ProtocolCountDto> protocols = PROTOCOLS.stream()
                .map(p -> new MetricsDto.ProtocolCountDto(
                        p.label(), metrics.getCounterValue("dns.protocol{" + p.metricKey() + "}")))
                .filter(p -> p.value() > 0)
                .toList();

        QueryStatsDto stats = queryLog == null
                ? QueryStatsDto.from(new com.example.dns.logging.QueryLogStats(
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, List.of()))
                : QueryStatsDto.from(queryLog.statistics(10));
        HttpRouter.respondJson(exchange, 200, new MetricsDto(
                counters, avgLatency, qps, cacheHitRate,
                counters.getOrDefault("dns.upstream.queries", 0L),
                upstreamAvgLatencyMs, protocols, stats, stats, upstreams));
    }
}