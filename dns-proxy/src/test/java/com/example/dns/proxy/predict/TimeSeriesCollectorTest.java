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

package com.example.dns.proxy.predict;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 小时时序收集器测试：惰性整点封口、环形缓冲 168 覆盖、重启回灌、QPS 差分窗。
 * 通过包可见的 {@code tick()} 直接驱动虚拟时钟，不依赖真实 sleep。
 */
class TimeSeriesCollectorTest {

    private static final long HOUR = 3_600_000L;

    /** 记录型 store 桩：捕获落库调用。 */
    private static final class RecordingStore implements PredictionStore {
        final List<long[]> sealed = new ArrayList<>();

        @Override
        public void saveHourTraffic(long sealedHour, long sealedCount) {
            sealed.add(new long[]{sealedHour, sealedCount});
        }

        @Override
        public void savePrediction(long predictedAtMs, long targetHour, long predictedCount,
                                   boolean warning, double confidence) {
            // 测试不关心预测落库
        }

        @Override
        public Double recentConfidence() {
            return null;
        }
    }

    /** 整点跨小时封口：累计到点即写环 + 触发 store 与 listener（需求"整点到达写入缓冲区并触发特征提取"）。 */
    @Test
    void sealsHourOnRolloverWithCallback() {
        long startHour = 490_000L;
        TimeSeriesCollector collector = new TimeSeriesCollector(
                () -> 0L, () -> (startHour + 1) * HOUR, 0L);
        RecordingStore store = new RecordingStore();
        collector.setPredictionStore(store);
        final long[] listenerArgs = new long[4];
        final boolean[] notified = {false};
        collector.setHourSealedListener(new TimeSeriesCollector.HourSealedListener() {
            @Override
            public void onHourSealed(long sealedHour, long sealedCount, long openHour, long openTotal) {
                listenerArgs[0] = sealedHour;
                listenerArgs[1] = sealedCount;
                listenerArgs[2] = openHour;
                listenerArgs[3] = openTotal;
                notified[0] = true;
            }
        });

        // 首采样建树；小时内两拍累计出 2 万；再跨整点触发封口
        collector.tick(startHour * HOUR + 1_000L, 10_000L);   // 建树拍
        collector.tick(startHour * HOUR + 2_000L, 20_000L);   // +10000
        assertEquals(startHour, collector.currentOpenHour());
        collector.tick(startHour * HOUR + 3_000L, 30_000L);   // +10000 → 本时累计 20000
        collector.tick((startHour + 1) * HOUR + 1_000L, 40_000L);

        assertEquals(1, store.sealed.size(), "跨整点必须恰触发一次封口落库");
        assertEquals(startHour, store.sealed.get(0)[0]);
        assertEquals(20_000L, store.sealed.get(0)[1], "封口量=开放小时累计差分 30000-10000");
        assertEquals(20_000L, collector.countAt(startHour));
        assertTrue(notified[0]);
        assertEquals(startHour, listenerArgs[0]);
        assertEquals(20_000L, listenerArgs[1]);
        assertEquals(startHour + 1, listenerArgs[2]);
        assertEquals(10_000L, listenerArgs[3], "新开放小时承接跨点后增量");
    }

    /** 管理端清除统计（计数归零）后增量按 0 处理：不倒扣、不虚构。 */
    @Test
    void negativeDeltaFromCounterClearTreatedAsZero() {
        TimeSeriesCollector collector = new TimeSeriesCollector(
                () -> 0L, () -> 500_000L * HOUR, 0L);
        collector.tick(500_000L * HOUR + 1_000L, 8_000L);
        collector.tick(500_000L * HOUR + 2_000L, 8_000L); // 建树后第一次采样开始累计
        collector.tick(500_000L * HOUR + 3_000L, 0L);    // 清除统计：total 回 0
        assertEquals(0L, collector.currentOpenHourTotal(), "清除统计当拍按 0 增量");
    }

    /** 环形容量：写满 168 后再进 1 个桶，最早桶被挤出（缺失哨兵 -1）。 */
    @Test
    void ringEvictsOldestBeyondCapacity() {
        TimeSeriesCollector collector = new TimeSeriesCollector(
                () -> 0L, () -> 1000L * HOUR, 0L);
        long oldest = 200_000L;
        for (long h = oldest; h < oldest + TimeSeriesCollector.RING_CAPACITY + 1; h++) {
            collector.recordHour(h, 100L + h);
        }
        assertEquals(-1L, collector.countAt(oldest), "第 169 个桶必须挤出最旧桶");
        assertEquals(100L + oldest + TimeSeriesCollector.RING_CAPACITY,
                collector.countAt(oldest + TimeSeriesCollector.RING_CAPACITY));
    }

    /** 重启回灌：封口桶进环、当前开放小时只作基线、未来桶忽略。 */
    @Test
    void seedBackfillsRingButOpenHourOnlyBaseline() {
        long openHour = 60_000L;
        TimeSeriesCollector collector = new TimeSeriesCollector(
                () -> 0L, () -> openHour * HOUR, 0L);
        Map<Long, Long> rows = new LinkedHashMap<>();
        rows.put(openHour - 1, 9_000L);
        rows.put(openHour, 4_000L);       // 上一轮已封口入库的本小时
        rows.put(openHour + 5, 888L);     // 时钟偏斜未来桶
        collector.seedFromDb(rows, openHour * HOUR + 100L);

        assertEquals(9_000L, collector.countAt(openHour - 1));
        assertTrue(collector.currentOpenHour() == openHour && collector.currentOpenHourTotal() == 4_000L,
                "开放小时桶必须作基线回填而非入完整环位: open=" + collector.currentOpenHour()
                        + " total=" + collector.currentOpenHourTotal());
        // 未来桶被忽略（见下方断言）
        collector.tick(openHour * HOUR + 2_000L, 100L);
        assertEquals(4_000L, collector.countAt(openHour), "基线不被首采样清零");
        assertFalse(collector.countAt(openHour + 5) == 888L, "未来桶必须忽略");
    }

    /** 周特征门槛：连续 168 桶达成、断一桶即降级。 */
    @Test
    void weekAvailabilityRequires168Continuous() {
        TimeSeriesCollector collector = new TimeSeriesCollector(
                () -> 0L, () -> 1000L * HOUR, 0L);
        long base = 300_000L;
        for (long h = base; h < base + 167; h++) {
            collector.recordHour(h, 500L);
        }
        assertFalse(collector.weekHistoryAvailable(), "167 小时不足以支撑周周期");
        collector.recordHour(base - 1, 500L);
        assertTrue(collector.weekHistoryAvailable());
    }

    /** QPS 差分环：按最近窗口秒均值（低谷/高峰判定入口的数据正确性）。 */
    @Test
    void averageQpsOverRecentWindow() {
        long startMs = 700_000L * HOUR;
        final long[] nowMs = {startMs};
        TimeSeriesCollector collector = new TimeSeriesCollector(
                () -> 0L, () -> nowMs[0], 0L);
        long total = 0L;
        collector.tick(nowMs[0], total);          // 建树
        for (int i = 1; i <= 10; i++) {
            nowMs[0] = startMs + i * 1_000L;
            total += 100L;                        // 每秒恒定 100 QPS
            collector.tick(nowMs[0], total);
        }
        assertEquals(100.0, collector.averageQps(300), 1.0);
        // 窗口只统计已采样秒：10 秒数据不会虚增/摊薄
        assertEquals(100.0, collector.averageQps(10), 0.5);
    }
}