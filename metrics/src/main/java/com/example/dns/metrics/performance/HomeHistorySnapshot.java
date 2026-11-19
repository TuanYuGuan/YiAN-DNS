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

import java.util.List;

/**
 * 首页卡片的历史曲线快照（最近 12 小时）。
 *
 * <p>QPS 为秒级序列；DNS 查询次数、拦截次数、解析失败次数、峰值 QPS 与缓存命中率
 * 均为<b>小时级桶（12 点）</b>——每个小时点是该小时内的单小时指标，不是累计和。
 * 所有序列按时间升序返回，空桶返回 0；缓存桶无样本时 hitRate 为 null。</p>
 */
public record HomeHistorySnapshot(
        long capturedAtMillis,
        int windowHours,
        QpsSeries qps,
        List<HistoryPoint> queries,
        List<HistoryPoint> blocked,
        CacheRatioSeries cacheHitRate,
        List<HistoryPoint> failures,
        List<PeakPoint> peakQps
) {

    public HomeHistorySnapshot {
        qps = qps == null ? new QpsSeries(1, 0L, 0L, new long[0]) : qps;
        queries = queries == null ? List.of() : List.copyOf(queries);
        blocked = blocked == null ? List.of() : List.copyOf(blocked);
        cacheHitRate = cacheHitRate == null ? new CacheRatioSeries(3600, List.of()) : cacheHitRate;
        failures = failures == null ? List.of() : List.copyOf(failures);
        peakQps = peakQps == null ? List.of() : List.copyOf(peakQps);
    }

    /** 秒级 QPS 序列；values 按时间升序，每秒一个点。 */
    public record QpsSeries(
            int intervalSeconds,
            long startEpochSecond,
            long endEpochSecond,
            long[] values
    ) {
        public QpsSeries {
            values = values == null ? new long[0] : values;
        }
    }

    /** 小时级查询量/拦截量/失败次数。 */
    public record HistoryPoint(long epochSecond, long count) {
    }

    /** 小时级峰值 QPS（单小时内最高 60 秒窗口平均）。 */
    public record PeakPoint(long epochSecond, double value) {
    }

    /** 小时级缓存命中率桶；hitRate 为 0~1，无样本时为 null。 */
    public record CachePoint(long epochSecond, Double hitRate, long hits, long misses) {
    }

    public record CacheRatioSeries(int intervalSeconds, List<CachePoint> points) {
        public CacheRatioSeries {
            points = points == null ? List.of() : List.copyOf(points);
        }
    }
}