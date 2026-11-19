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

package com.example.dns.metrics.performance;

/**
 * 首页性能与质量指标的统一快照。
 *
 * <p>{@code peakQps} 为最近 1 小时窗口峰值（诊断口径，随窗口滑出回落）；
 * {@code lifetimePeakQps} 为启动至今最高 60 秒窗口平均 QPS（峰值卡片主值，单调不减）；
 * {@code failures} 等窗口字段来自滑动窗口；
 * {@code currentHourFailures} 为当前自然小时的失败累加值（小时桶，整点重置）；
 * {@code lifetimeFailures} 为启动至今的失败累计总数（单调累加，不重置）；
 * {@code series} 为最近 5 分钟的 5 秒粒度实时序列（当前 QPS + P 分位）。</p>
 */
public record PerformanceSnapshot(
        long capturedAtMillis,
        int latencyWindowSeconds,
        int peakQpsWindowSeconds,
        int failureWindowSeconds,
        long totalQueriesInWindow,
        LatencySnapshot latency,
        double peakQps,
        double lifetimePeakQps,
        FailuresSnapshot failures,
        long currentHourFailures,
        long lifetimeFailures,
        FiveSecondSamples.Series series
) {

    public PerformanceSnapshot {
        latency = latency == null
                ? new LatencySnapshot(null, null, null, null)
                : latency;
        lifetimePeakQps = Math.max(lifetimePeakQps, 0.0);
        failures = failures == null
                ? FailuresSnapshot.empty(failureWindowSeconds)
                : failures;
        currentHourFailures = Math.max(currentHourFailures, 0L);
        lifetimeFailures = Math.max(lifetimeFailures, 0L);
        series = series == null
                ? new FiveSecondSamples.Series(FiveSecondSamples.INTERVAL_SECONDS, java.util.List.of())
                : series;
    }
}