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

import com.example.dns.metrics.performance.FiveSecondSamples;
import com.example.dns.metrics.performance.LatencyPercentiles;
import com.example.dns.metrics.performance.PerformanceSnapshot;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * GET /api/metrics/performance 响应：首页第二排指标卡片与实时折线的统一快照。
 *
 * <p>{@code peakQps.lifetime} 为启动至今峰值（卡片主值，单调不减），
 * {@code peakQps.value} 为最近 1 小时窗口峰值（诊断口径）。
 * {@code failures.lifetime} 为启动至今的失败累计总数（卡片显示值，
 * 与 dns.query.total 同为单调累加、不重置）；{@code failures.total/rate} 为
 * 60 秒滑动窗口（失败率与颜色阈值用）；{@code failures.currentHour} 为当前
 * 自然小时累加值（整点重置）。{@code series} 为 5 秒粒度 60 点（最近 5 分钟）的
 * 实时序列——当前 QPS 与 P50/P95/P99/P999，空桶字段为 null。
 * {@code refreshIntervalMs} 为建议的前端刷新周期（5 秒）。</p>
 */
public record PerformanceMetricsDto(
        long capturedAt,
        long refreshIntervalMs,
        int latencyWindowSeconds,
        int peakQpsWindowSeconds,
        int failureWindowSeconds,
        long totalQueriesInWindow,
        LatencyDto latency,
        PeakQpsDto peakQps,
        FailuresDto failures,
        SeriesDto series
) {

    public static final long REFRESH_INTERVAL_MS = 5_000L;

    public record LatencyDto(
            PercentilesDto overall,
            PercentilesDto cacheHit,
            PercentilesDto cacheMiss,
            Map<String, PercentilesDto> upstreams
    ) {
        public LatencyDto {
            overall = overall == null ? PercentilesDto.empty() : overall;
            cacheHit = cacheHit == null ? PercentilesDto.empty() : cacheHit;
            cacheMiss = cacheMiss == null ? PercentilesDto.empty() : cacheMiss;
            upstreams = upstreams == null ? Map.of() : Map.copyOf(upstreams);
        }
    }

    public record PercentilesDto(double p50Ms, double p95Ms, double p99Ms, double p999Ms, long samples) {
        public static PercentilesDto empty() {
            return new PercentilesDto(-1.0, -1.0, -1.0, -1.0, 0L);
        }

        static PercentilesDto from(LatencyPercentiles percentiles) {
            if (percentiles == null) {
                return empty();
            }
            return new PercentilesDto(percentiles.p50Ms(), percentiles.p95Ms(),
                    percentiles.p99Ms(), percentiles.p999Ms(), percentiles.samples());
        }
    }

    /**
     * 峰值 QPS：{@code lifetime} 为启动至今最高 60 秒窗口平均 QPS（卡片主值，
     * 单调不减、永不下降）；{@code value} 为最近 1 小时窗口峰值（诊断口径，
     * 随窗口滑出回落）；{@code windowSeconds/minuteWindows} 描述 value 的窗口口径。
     */
    public record PeakQpsDto(double lifetime, double value, int windowSeconds, int minuteWindows) {
    }

    /**
     * 解析失败：{@code lifetime} 为启动至今累计（卡片主值）；
     * {@code total/rate} 为 60 秒窗口（失败率）；{@code currentHour} 为当前小时累加值。
     */
    public record FailuresDto(
            long total,
            long currentHour,
            long lifetime,
            long upstreamTimeoutOrServfail,
            long refused,
            long nxdomain,
            double rate,
            int windowSeconds
    ) {
    }

    /** 5 秒粒度实时序列（60 点 / 5 分钟）；无采样点字段为 null，前端显示 null。 */
    public record SeriesDto(int intervalSeconds, List<SeriesPointDto> points) {
        public SeriesDto {
            points = points == null ? List.of() : List.copyOf(points);
        }
    }

    public record SeriesPointDto(
            long epochSecond,
            Double qps,
            Double p50Ms,
            Double p95Ms,
            Double p99Ms,
            Double p999Ms
    ) {
    }

    public static PerformanceMetricsDto from(PerformanceSnapshot snapshot) {
        if (snapshot == null) {
            return empty();
        }
        Map<String, PercentilesDto> upstreams = new LinkedHashMap<>();
        snapshot.latency().upstreams().forEach((key, value) ->
                upstreams.put(key, PercentilesDto.from(value)));
        LatencyDto latency = new LatencyDto(
                PercentilesDto.from(snapshot.latency().overall()),
                PercentilesDto.from(snapshot.latency().cacheHit()),
                PercentilesDto.from(snapshot.latency().cacheMiss()),
                upstreams);
        PeakQpsDto peakQps = new PeakQpsDto(
                snapshot.lifetimePeakQps(),
                snapshot.peakQps(),
                snapshot.peakQpsWindowSeconds(),
                snapshot.peakQpsWindowSeconds() / 60);
        FailuresDto failures = new FailuresDto(
                snapshot.failures().total(),
                snapshot.currentHourFailures(),
                snapshot.lifetimeFailures(),
                snapshot.failures().upstreamTimeoutOrServfail(),
                snapshot.failures().refused(),
                snapshot.failures().nxdomain(),
                snapshot.failures().rate(),
                snapshot.failures().windowSeconds());
        List<SeriesPointDto> points = new ArrayList<>(snapshot.series().points().size());
        snapshot.series().points().forEach(s -> points.add(new SeriesPointDto(
                s.epochSecond(), s.qps(), s.p50Ms(), s.p95Ms(), s.p99Ms(), s.p999Ms())));
        SeriesDto series = new SeriesDto(snapshot.series().intervalSeconds(), points);
        return new PerformanceMetricsDto(
                snapshot.capturedAtMillis(),
                REFRESH_INTERVAL_MS,
                snapshot.latencyWindowSeconds(),
                snapshot.peakQpsWindowSeconds(),
                snapshot.failureWindowSeconds(),
                snapshot.totalQueriesInWindow(),
                latency,
                peakQps,
                failures,
                series);
    }

    public static PerformanceMetricsDto empty() {
        return new PerformanceMetricsDto(
                System.currentTimeMillis(),
                REFRESH_INTERVAL_MS,
                com.example.dns.metrics.performance.PerformanceMetrics.LATENCY_WINDOW_SECONDS,
                com.example.dns.metrics.performance.PerformanceMetrics.PEAK_QPS_WINDOW_SECONDS,
                com.example.dns.metrics.performance.PerformanceMetrics.FAILURE_WINDOW_SECONDS,
                0L,
                new LatencyDto(null, null, null, null),
                new PeakQpsDto(0.0, 0.0,
                        com.example.dns.metrics.performance.PerformanceMetrics.PEAK_QPS_WINDOW_SECONDS,
                        com.example.dns.metrics.performance.PerformanceMetrics.PEAK_QPS_WINDOW_SECONDS / 60),
                new FailuresDto(0L, 0L, 0L, 0L, 0L, 0L, 0.0,
                        com.example.dns.metrics.performance.PerformanceMetrics.FAILURE_WINDOW_SECONDS),
                new SeriesDto(FiveSecondSamples.INTERVAL_SECONDS, List.of()));
    }
}