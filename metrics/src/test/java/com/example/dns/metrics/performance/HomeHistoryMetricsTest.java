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
 * 历史曲线采集：12 小时秒级 QPS、小时级查询/拦截/失败/峰值/缓存命中率（单小时指标）。
 */
class HomeHistoryMetricsTest {

    private static final long START_NANOS = 1_000_000_000_000L;
    private static final long START_HOUR = 1_000_000L;

    private final AtomicLong nanoClock = new AtomicLong(START_NANOS);
    private final AtomicLong epochMillis = new AtomicLong(START_HOUR * 3_600_000L);

    @Test
    void 秒级QPS历史保留十二小时并在过期后归零() {
        SlidingQpsWindow window = new SlidingQpsWindow(nanoClock::get);
        for (int i = 0; i < 5; i++) {
            window.recordQuery();
        }

        long nowSecond = nanoClock.get() / 1_000_000_000L;
        long[] values = window.perSecondHistory(nowSecond, SlidingQpsWindow.HISTORY_SECONDS);

        assertEquals(SlidingQpsWindow.HISTORY_SECONDS, values.length);
        assertEquals(5, values[values.length - 1], "最后一个秒桶应是当前秒");

        nanoClock.addAndGet((SlidingQpsWindow.HISTORY_SECONDS + 1) * 1_000_000_000L);
        long laterSecond = nanoClock.get() / 1_000_000_000L;
        long[] later = window.perSecondHistory(laterSecond, SlidingQpsWindow.HISTORY_SECONDS);

        assertEquals(0, Arrays.stream(later).sum(), "超过 12 小时的秒桶必须被环形缓冲淘汰");
    }

    @Test
    void 查询量与拦截量按小时滚动且保留十二个点() {
        HomeHistoryMetrics history = new HomeHistoryMetrics(epochMillis::get);
        for (int i = 0; i < 3; i++) {
            history.recordQuery();
        }
        for (int i = 0; i < 2; i++) {
            history.recordBlocked();
        }

        HomeHistorySnapshot snapshot = history.snapshot(epochMillis.get(),
                nanoClock.get() / 1_000_000_000L, new SlidingQpsWindow(nanoClock::get));

        assertEquals(12, snapshot.queries().size());
        assertEquals(3, snapshot.queries().get(11).count());
        assertEquals(2, snapshot.blocked().get(11).count());

        epochMillis.addAndGet(3_600_000L);
        history.recordQuery();
        snapshot = history.snapshot(epochMillis.get(),
                nanoClock.get() / 1_000_000_000L, new SlidingQpsWindow(nanoClock::get));

        assertEquals(1, snapshot.queries().get(11).count(), "新小时重新计数");
        assertEquals(3, snapshot.queries().get(10).count(), "上一小时数据保留");
        assertEquals(0, snapshot.blocked().get(11).count(), "上一小时拦截量不应延续到新小时");
        assertEquals(2, snapshot.blocked().get(10).count());
    }

    @Test
    void 解析失败按小时累加且滑出窗口前不归零() {
        HomeHistoryMetrics history = new HomeHistoryMetrics(epochMillis::get);
        history.recordFailure(FailureKind.UPSTREAM);
        history.recordFailure(FailureKind.REFUSED);
        history.recordFailure(FailureKind.NXDOMAIN);

        HomeHistorySnapshot snapshot = history.snapshot(epochMillis.get(),
                nanoClock.get() / 1_000_000_000L, new SlidingQpsWindow(nanoClock::get));

        assertEquals(12, snapshot.failures().size(), "失败折线必须是 12 个小时点");
        assertEquals(2, snapshot.failures().get(11).count(),
                "当前小时失败次数：UPSTREAM+REFUSED 累加，NXDOMAIN 不计");
        assertEquals(2, history.currentHourFailures(epochMillis.get()),
                "卡片累加值与折线当前小时点一致");

        // 推进 1 小时后：新小时从 0 重新累加，上一小时保留——单小时指标不是累计和
        epochMillis.addAndGet(3_600_000L);
        history.recordFailure(FailureKind.REFUSED);
        snapshot = history.snapshot(epochMillis.get(),
                nanoClock.get() / 1_000_000_000L, new SlidingQpsWindow(nanoClock::get));

        assertEquals(1, snapshot.failures().get(11).count(), "新小时重新累加");
        assertEquals(2, snapshot.failures().get(10).count(), "上一小时失败次数保留，不被清空");
        assertEquals(1, history.currentHourFailures(epochMillis.get()));
    }

    @Test
    void 缓存命中率按小时聚合且无样本返回null() {
        HomeHistoryMetrics history = new HomeHistoryMetrics(epochMillis::get);
        for (int i = 0; i < 3; i++) {
            history.recordCacheHit();
        }
        history.recordCacheMiss();

        HomeHistorySnapshot snapshot = history.snapshot(epochMillis.get(),
                nanoClock.get() / 1_000_000_000L, new SlidingQpsWindow(nanoClock::get));
        assertEquals(12, snapshot.cacheHitRate().points().size(),
                "缓存命中率与其余非实时指标一致按小时聚合，12 小时 12 个点");
        assertEquals(3_600, snapshot.cacheHitRate().intervalSeconds());
        HomeHistorySnapshot.CachePoint current = snapshot.cacheHitRate().points().get(11);

        assertEquals(3, current.hits());
        assertEquals(1, current.misses());
        assertEquals(0.75, current.hitRate().doubleValue(), 0.0001);
        assertNull(snapshot.cacheHitRate().points().get(10).hitRate(),
                "没有查询的小时桶应返回 null，而不是 0%");

        epochMillis.addAndGet(3_600_000L);
        history.recordCacheMiss();
        snapshot = history.snapshot(epochMillis.get(),
                nanoClock.get() / 1_000_000_000L, new SlidingQpsWindow(nanoClock::get));

        assertEquals(0.0, snapshot.cacheHitRate().points().get(11).hitRate().doubleValue(), 0.0001);
        assertEquals(0.75, snapshot.cacheHitRate().points().get(10).hitRate().doubleValue(), 0.0001,
                "上一个小时桶的命中率必须保留");
    }

    @Test
    void 峰值QPS按小时输出十二个单小时点() {
        SlidingQpsWindow window = new SlidingQpsWindow(nanoClock::get);
        for (int i = 0; i < 120; i++) {
            window.recordQuery();
        }
        long nowSecond = nanoClock.get() / 1_000_000_000L;
        long nowEpochSecond = epochMillis.get() / 1_000L;

        double[] peaks = window.hourlyPeakQps(nowSecond, nowEpochSecond, 12);

        assertEquals(12, peaks.length);
        assertTrue(peaks[11] > 0.0, "当前小时有 120 次查询，单小时峰值必须大于 0");
        // 时钟未推进：当前小时只有 1 秒数据，窗口收缩为 1 秒 → 120/1 = 120 QPS
        assertEquals(120.0, peaks[11], 0.0001,
                "当前小时不足 60 秒时按已有秒数收缩窗口，不除满 60");
        for (int i = 0; i < 11; i++) {
            assertEquals(0.0, peaks[i], "历史小时无数据时峰值为 0，不跨小时取数");
        }
    }
}