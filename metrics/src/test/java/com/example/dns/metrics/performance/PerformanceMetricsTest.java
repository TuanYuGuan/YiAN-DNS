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

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 指标门面：整体/缓存命中/缓存未命中/上游维度拆分，以及失败分类与失败率。
 */
class PerformanceMetricsTest {

    private static final long ONE_MILLI = 1_000_000L;
    private final AtomicLong clock = new AtomicLong(1_000_000_000_000L);

    @Test
    void 延迟维度按缓存命中和上游节点拆分() {
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get);

        for (int i = 0; i < 10; i++) {
            metrics.recordLatency(2 * ONE_MILLI, true, "1.1.1.1:53");
        }
        for (int i = 0; i < 10; i++) {
            metrics.recordLatency(20 * ONE_MILLI, false, "1.1.1.1:53");
        }

        LatencySnapshot latency = metrics.snapshot().latency();

        assertEquals(20, latency.overall().samples());
        assertEquals(10, latency.cacheHit().samples());
        assertEquals(10, latency.cacheMiss().samples());
        assertEquals(10, latency.upstreams().get("1.1.1.1:53").samples(),
                "缓存命中不得重复计入上游维度");
        assertTrue(latency.overall().p95Ms() >= 15.0,
                "整体 P95 应由 20ms 的未命中样本抬高");
    }

    @Test
    void 失败分类与失败率基于同一六十秒窗口() {
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get);
        for (int i = 0; i < 100; i++) {
            metrics.recordQuery();
        }
        for (int i = 0; i < 4; i++) {
            metrics.recordFailure(FailureKind.UPSTREAM);
        }
        for (int i = 0; i < 2; i++) {
            metrics.recordFailure(FailureKind.REFUSED);
        }
        for (int i = 0; i < 2; i++) {
            metrics.recordFailure(FailureKind.NXDOMAIN);
        }

        PerformanceSnapshot snapshot = metrics.snapshot();

        assertEquals(100, snapshot.totalQueriesInWindow());
        assertEquals(6, snapshot.failures().total(), "NXDOMAIN 不计入失败总数");
        assertEquals(4, snapshot.failures().upstreamTimeoutOrServfail());
        assertEquals(2, snapshot.failures().refused());
        assertEquals(2, snapshot.failures().nxdomain(), "NXDOMAIN 单列观察");
        assertEquals(0.06, snapshot.failures().rate(), 0.000001);
        assertEquals(SlidingFailureStats.WINDOW_SECONDS, snapshot.failures().windowSeconds());
    }

    @Test
    void NXDOMAIN属于正常业务响应不参与失败率() {
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get);
        for (int i = 0; i < 100; i++) {
            metrics.recordQuery();
        }
        for (int i = 0; i < 100; i++) {
            metrics.recordFailure(FailureKind.NXDOMAIN);
        }

        FailuresSnapshot failures = metrics.snapshot().failures();

        assertEquals(0, failures.total(), "NXDOMAIN 必须视为成功处理");
        assertEquals(100, failures.nxdomain());
        assertEquals(0.0, failures.rate());
    }

    @Test
    void 失败率被硬性限制在百分之一百以内() {
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get);
        metrics.recordQuery();
        // 非法写入两条失败（生产中每条查询只会上报一次失败），验证 API 的兜底上限。
        metrics.recordFailure(FailureKind.UPSTREAM);
        metrics.recordFailure(FailureKind.REFUSED);

        FailuresSnapshot failures = metrics.snapshot().failures();

        assertEquals(1.0, failures.rate(), "失败率绝不能超过 100%");
    }

    @Test
    void 失败记录使用查询入口秒保证窗口一致() {
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get);
        long querySecond = metrics.recordQuery();

        // 模拟响应跨秒完成：入口秒仍应作为失败归属，而不是当前完成秒。
        clock.addAndGet(5_000_000_000L);
        metrics.recordFailure(FailureKind.UPSTREAM, querySecond);

        clock.set(1_060_000_000_000L);
        FailuresSnapshot failures = metrics.snapshot().failures();

        assertEquals(0, failures.total(),
                "入口秒已滑出 60 秒窗口时，失败也必须一起滑出，不能残留在分母之外");
        assertEquals(0.0, failures.rate());
    }

    @Test
    void 失败率分母为零时返回零且不产生NaN() {
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get);
        metrics.recordFailure(FailureKind.REFUSED);

        FailuresSnapshot failures = metrics.snapshot().failures();

        assertEquals(1, failures.total());
        assertEquals(0.0, failures.rate());
    }

    @Test
    void 峰值QPS卡片口径为启动至今最高且不随窗口回落() {
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get);
        for (int i = 0; i < 120; i++) {
            metrics.recordQuery();
        }

        PerformanceSnapshot first = metrics.snapshot();
        assertEquals(120.0 / 60.0, first.peakQps(), 0.0001,
                "1 小时窗口峰值：120 次查询落在同一 60 秒窗口");
        assertEquals(120.0 / 60.0, first.lifetimePeakQps(), 0.0001,
                "启动至今峰值与窗口峰值一致");

        // 推进 1 小时：1 小时窗口峰值回落，启动至今峰值必须保持
        clock.addAndGet(3_600_000_000_000L);
        PerformanceSnapshot later = metrics.snapshot();
        assertEquals(0.0, later.peakQps(), 0.0001, "一小时前的尖峰滑出 1 小时窗口");
        assertEquals(120.0 / 60.0, later.lifetimePeakQps(), 0.0001,
                "峰值卡片主值 = 启动至今最高，不得下降");
        assertTrue(later.lifetimePeakQps() >= later.peakQps(),
                "lifetime 必须恒大于等于 1 小时窗口峰值");
    }

    @Test
    void 清除统计数据后所有指标归零并可重新计数() {
        AtomicLong epochMillis = new AtomicLong(1_000_000L * 3_600_000L);
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get, epochMillis::get);
        for (int i = 0; i < 120; i++) {
            metrics.recordQuery();
        }
        metrics.recordFailure(FailureKind.UPSTREAM);
        metrics.recordLatency(3_000_000L, false, "1.1.1.1:53");
        metrics.recordBlocked();
        metrics.recordCacheAccess(false, true);

        metrics.clear();

        PerformanceSnapshot snapshot = metrics.snapshot();
        assertEquals(0, snapshot.totalQueriesInWindow(), "清除后 60 秒查询窗口归零");
        assertEquals(0.0, snapshot.peakQps(), 0.0001, "清除后 1 小时窗口峰值归零");
        assertEquals(0.0, snapshot.lifetimePeakQps(), 0.0001, "清除后启动至今峰值归零");
        assertEquals(0, snapshot.failures().total(), "清除后失败窗口归零");
        assertEquals(0, snapshot.lifetimeFailures(), "清除后启动至今失败累计归零");
        assertEquals(0, snapshot.currentHourFailures(), "清除后当前小时失败归零");
        assertEquals(0, snapshot.latency().overall().samples(), "清除后延迟直方图归零");

        HomeHistorySnapshot history = metrics.snapshotHistory();
        assertEquals(0, history.queries().get(11).count(), "清除后小时查询折线归零");
        assertEquals(0, history.blocked().get(11).count(), "清除后小时拦截折线归零");
        assertEquals(0, history.failures().get(11).count(), "清除后小时失败折线归零");
        assertEquals(0, history.cacheHitRate().points().get(11).hits(), "清除后缓存命中归零");
        assertEquals(0, history.cacheHitRate().points().get(11).misses(), "清除后缓存未命中归零");
        assertEquals(0, Arrays.stream(history.qps().values()).sum(), "清除后秒级 QPS 曲线归零");

        // 清除后统计从零重新开始，可正常继续计数
        metrics.recordQuery();
        assertEquals(1, metrics.snapshot().totalQueriesInWindow(), "清除后可重新计数");
    }

    @Test
    void 无延迟样本时四个分位数均为负一() {
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get);

        LatencyPercentiles overall = metrics.snapshot().latency().overall();

        assertEquals(0, overall.samples());
        assertEquals(-1.0, overall.p50Ms());
        assertEquals(-1.0, overall.p999Ms());
    }

    @Test
    void 历史曲线包含秒级QPS与小时桶单小时指标() {
        AtomicLong epochMillis = new AtomicLong(1_000_000L * 3_600_000L);
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get, epochMillis::get);

        for (int i = 0; i < 10; i++) {
            metrics.recordQuery();
        }
        for (int i = 0; i < 3; i++) {
            metrics.recordBlocked();
        }
        for (int i = 0; i < 6; i++) {
            metrics.recordCacheAccess(true, true);
        }
        for (int i = 0; i < 4; i++) {
            metrics.recordCacheAccess(false, true);
        }
        metrics.recordCacheAccess(false, false);

        HomeHistorySnapshot history = metrics.snapshotHistory();

        assertEquals(12, history.windowHours());
        assertEquals(43_200, history.qps().values().length);
        assertEquals(10, history.qps().values()[43_199]);
        assertEquals(12, history.queries().size(), "查询量折线 12 个小时点");
        assertEquals(10, history.queries().get(11).count());
        assertEquals(3, history.blocked().get(11).count());
        assertEquals(12, history.failures().size(), "失败折线 12 个小时点");
        assertEquals(12, history.peakQps().size(), "峰值折线 12 个小时点");
        HomeHistorySnapshot.CachePoint cache = history.cacheHitRate().points().get(11);
        assertEquals(12, history.cacheHitRate().points().size(),
                "缓存命中率按小时聚合，12 小时 12 个点");
        assertEquals(6, cache.hits());
        assertEquals(4, cache.misses(), "没有上游参与的本地应答不得计入缓存未命中");
        assertEquals(0.6, cache.hitRate().doubleValue(), 0.0001);
    }

    @Test
    void 解析失败双写小时桶与六十秒窗口() {
        AtomicLong epochMillis = new AtomicLong(1_000_000L * 3_600_000L);
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get, epochMillis::get);
        metrics.recordQuery();
        metrics.recordFailure(FailureKind.UPSTREAM);
        metrics.recordFailure(FailureKind.REFUSED);
        metrics.recordFailure(FailureKind.NXDOMAIN);

        PerformanceSnapshot snapshot = metrics.snapshot();

        assertEquals(2, snapshot.failures().total(), "60 秒窗口：NXDOMAIN 不计");
        assertEquals(2, snapshot.currentHourFailures(),
                "小时累加值与窗口值同口径（NXDOMAIN 不计），且不会随秒滑出衰减");
        assertEquals(2, snapshot.lifetimeFailures(),
                "启动至今累计与失败总数同口径（NXDOMAIN 不计），卡片主值");

        // 60 秒窗口滑出后归零，但小时桶与累计总数必须保留——这正是“自动归0”的修复点
        clock.addAndGet(61_000_000_000L);
        PerformanceSnapshot later = metrics.snapshot();
        assertEquals(0, later.failures().total(), "60 秒窗口按设计滑出");
        assertEquals(2, later.currentHourFailures(),
                "小时桶不衰减：同小时内失败次数持续累加保留");
        assertEquals(2, later.lifetimeFailures(),
                "累计总数不随 60 秒窗口滑出归零（卡片主值，与 dns.query.total 同生命周期）");
        metrics.recordFailure(FailureKind.REFUSED);
        assertEquals(3, metrics.snapshot().lifetimeFailures(),
                "累计总数单调递增，窗口/整点都不重置");
    }

    @Test
    void 实时序列每五秒一桶且空桶为null() {
        AtomicLong epochMillis = new AtomicLong(1_000_000L * 3_600_000L);
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get, epochMillis::get);
        for (int i = 0; i < 60; i++) {
            metrics.recordQuery();
        }
        metrics.recordLatency(5_000_000L, false, "1.1.1.1:53");

        FiveSecondSamples.Series series = metrics.snapshot().series();

        assertEquals(5, series.intervalSeconds(), "实时序列粒度 5 秒");
        assertEquals(60, series.points().size(), "5 分钟 = 60 个点");
        FiveSecondSamples.Sample last = series.points().get(59);
        assertEquals(1.0, last.qps(), 0.0001,
                "60 秒窗口平均 QPS = 60/60 = 1");
        assertTrue(last.p50Ms() != null && last.p50Ms() >= 5.0,
                "有延迟样本时 P50 落入 5-10ms 桶");

        // 同一 5 秒桶内再次快照：不覆盖首采样
        double firstQps = last.qps();
        metrics.recordQuery();
        FiveSecondSamples.Sample again = metrics.snapshot().series().points().get(59);
        assertEquals(firstQps, again.qps(), 0.0001, "每 5 秒桶只采样一次，不被后续快照覆盖");

        // 跨 5 秒桶后产生新点，旧点保持
        epochMillis.addAndGet(5_000L);
        clock.addAndGet(5_000_000_000L);
        FiveSecondSamples.Series next = metrics.snapshot().series();
        assertEquals(60, next.points().size(), "窗口滚动仍保持 60 点");
        assertTrue(next.points().get(58).qps() != null, "历史采样点保留");
        assertTrue(next.points().get(59).qps() != null, "新桶已采样");
    }

    @Test
    void 实时序列无延迟样本时分位数为null() {
        AtomicLong epochMillis = new AtomicLong(1_000_000L * 3_600_000L);
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get, epochMillis::get);

        FiveSecondSamples.Sample last = metrics.snapshot().series().points().get(59);

        assertNull(last.p50Ms(), "无样本的分位数为 null（前端显示 null），不是 0");
        assertNull(last.p999Ms());
    }

    @Test
    void 热路径采集开销可忽略() {
        PerformanceMetrics metrics = new PerformanceMetrics(clock::get);
        long start = System.nanoTime();
        for (int i = 0; i < 200_000; i++) {
            metrics.recordQuery();
            metrics.recordLatency(3 * ONE_MILLI, i % 2 == 0, "1.1.1.1:53");
        }
        metrics.recordFailure(FailureKind.UPSTREAM);
        long elapsedMillis = (System.nanoTime() - start) / 1_000_000L;

        assertTrue(elapsedMillis < 5_000L,
                "20 万次查询采集耗时应远低于 5 秒，实际 " + elapsedMillis + "ms");
        assertEquals(200_000, metrics.snapshot().latency().overall().samples());
    }
}