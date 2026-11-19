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

import com.example.dns.metrics.performance.HomeHistorySnapshot;

import java.util.ArrayList;
import java.util.List;

/**
 * GET /api/metrics/history 响应：首页卡片的最近 12 小时曲线。
 *
 * <p>查询量、拦截量、解析失败次数、峰值 QPS 与缓存命中率均为<b>小时级（12 点，
 * intervalSeconds=3600）</b>——每个点是该小时内的单小时指标，不是累计和；
 * 无样本的小时 count/hitRate 落 0 / null，前端悬停显示历史小时 + 0。
 * QPS 秒级序列（43200 点）保留供兼容消费方；建议前端每 30 秒刷新一次。</p>
 */
public record HomeHistoryDto(
        long capturedAt,
        int windowHours,
        long refreshIntervalMs,
        QpsSeriesDto qps,
        SeriesDto queries,
        SeriesDto blocked,
        CacheSeriesDto cacheHitRate,
        SeriesDto failures,
        PeakSeriesDto peakQps
) {

    public static final long REFRESH_INTERVAL_MS = 30_000L;
    /** 小时级序列的固定间隔（秒）。 */
    public static final int HOUR_INTERVAL_SECONDS = 3_600;

    public record QpsSeriesDto(
            int intervalSeconds,
            long startEpochSecond,
            long endEpochSecond,
            long[] values
    ) {
        public QpsSeriesDto {
            values = values == null ? new long[0] : values;
        }
    }

    public record PointDto(long epochSecond, long count) {
    }

    /** 小时级计数序列包装：{intervalSeconds, points}，前端按 points[0].epochSecond + index*interval 反算时间。 */
    public record SeriesDto(int intervalSeconds, List<PointDto> points) {
        public SeriesDto {
            points = points == null ? List.of() : List.copyOf(points);
        }
    }

    public record PeakPointDto(long epochSecond, double value) {
    }

    public record PeakSeriesDto(int intervalSeconds, List<PeakPointDto> points) {
        public PeakSeriesDto {
            points = points == null ? List.of() : List.copyOf(points);
        }
    }

    public record CachePointDto(long epochSecond, Double hitRate, long hits, long misses) {
    }

    public record CacheSeriesDto(int intervalSeconds, List<CachePointDto> points) {
        public CacheSeriesDto {
            points = points == null ? List.of() : List.copyOf(points);
        }
    }

    public static HomeHistoryDto from(HomeHistorySnapshot snapshot) {
        if (snapshot == null) {
            return empty();
        }
        List<PointDto> queries = new ArrayList<>(snapshot.queries().size());
        snapshot.queries().forEach(p -> queries.add(new PointDto(p.epochSecond(), p.count())));
        List<PointDto> blocked = new ArrayList<>(snapshot.blocked().size());
        snapshot.blocked().forEach(p -> blocked.add(new PointDto(p.epochSecond(), p.count())));
        List<PointDto> failures = new ArrayList<>(snapshot.failures().size());
        snapshot.failures().forEach(p -> failures.add(new PointDto(p.epochSecond(), p.count())));
        List<PeakPointDto> peakPoints = new ArrayList<>(snapshot.peakQps().size());
        snapshot.peakQps().forEach(p -> peakPoints.add(new PeakPointDto(p.epochSecond(), p.value())));
        List<CachePointDto> cachePoints = new ArrayList<>(snapshot.cacheHitRate().points().size());
        snapshot.cacheHitRate().points().forEach(p -> cachePoints.add(
                new CachePointDto(p.epochSecond(), p.hitRate(), p.hits(), p.misses())));
        HomeHistorySnapshot.QpsSeries qps = snapshot.qps();
        return new HomeHistoryDto(
                snapshot.capturedAtMillis(),
                snapshot.windowHours(),
                REFRESH_INTERVAL_MS,
                new QpsSeriesDto(qps.intervalSeconds(), qps.startEpochSecond(),
                        qps.endEpochSecond(), qps.values()),
                new SeriesDto(HOUR_INTERVAL_SECONDS, queries),
                new SeriesDto(HOUR_INTERVAL_SECONDS, blocked),
                new CacheSeriesDto(snapshot.cacheHitRate().intervalSeconds(), cachePoints),
                new SeriesDto(HOUR_INTERVAL_SECONDS, failures),
                new PeakSeriesDto(HOUR_INTERVAL_SECONDS, peakPoints));
    }

    public static HomeHistoryDto empty() {
        return new HomeHistoryDto(
                System.currentTimeMillis(),
                12,
                REFRESH_INTERVAL_MS,
                new QpsSeriesDto(1, 0L, 0L, new long[0]),
                new SeriesDto(HOUR_INTERVAL_SECONDS, List.of()),
                new SeriesDto(HOUR_INTERVAL_SECONDS, List.of()),
                new CacheSeriesDto(HOUR_INTERVAL_SECONDS, List.of()),
                new SeriesDto(HOUR_INTERVAL_SECONDS, List.of()),
                new PeakSeriesDto(HOUR_INTERVAL_SECONDS, List.of()));
    }
}