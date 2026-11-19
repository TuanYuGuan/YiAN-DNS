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

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;

/**
 * 首页卡片的历史曲线采集：小时级查询量/拦截量/解析失败次数/峰值 QPS/缓存命中率。
 *
 * <p>所有计数使用无锁小时槽 + LongAdder，不进入查询线程的锁竞争路径。
 * 时间轴使用 wall clock（{@code System.currentTimeMillis()}），保证前端能直接显示
 * "最近 12 小时"的真实时间；QPS 秒级序列由 {@link SlidingQpsWindow} 提供。</p>
 *
 * <p><b>单小时指标语义：</b>每个点只统计该自然小时内的量（小时桶内累加、整点换槽
 * 重新起算），不是启动至今的累计和。解析失败按小时累加——与 60 秒滑动窗口不同，
 * 小时桶不会在无新失败时自动衰减归零，只在滑出 12 小时窗口后被淘汰。</p>
 */
public final class HomeHistoryMetrics {

    public static final int WINDOW_HOURS = 12;
    /** 缓存命中率与其余非实时指标一致，按小时聚合：12 小时 = 12 个点。 */
    public static final int CACHE_BUCKET_SECONDS = 3_600;

    private static final long HOUR_MILLIS = 3_600_000L;
    private static final long CACHE_BUCKET_MILLIS = CACHE_BUCKET_SECONDS * 1_000L;

    private final LongSupplier epochMillis;
    private final HourlyCounter queries;
    private final HourlyCounter blocked;
    private final HourlyCounter failures;
    private final CacheRatio cacheRatio;

    public HomeHistoryMetrics() {
        this(System::currentTimeMillis);
    }

    public HomeHistoryMetrics(LongSupplier epochMillis) {
        this.epochMillis = epochMillis;
        this.queries = new HourlyCounter(epochMillis, WINDOW_HOURS);
        this.blocked = new HourlyCounter(epochMillis, WINDOW_HOURS);
        this.failures = new HourlyCounter(epochMillis, WINDOW_HOURS);
        this.cacheRatio = new CacheRatio(epochMillis, CACHE_BUCKET_MILLIS,
                WINDOW_HOURS * 3_600 / CACHE_BUCKET_SECONDS);
    }

    /** 查询进入网关：计入当前小时的查询量。 */
    public void recordQuery() {
        queries.increment();
    }

    /** 命中任意非 PASS 过滤动作（拦截/重写）：计入当前小时的拦截量。 */
    public void recordBlocked() {
        blocked.increment();
    }

    /**
     * 计入当前小时的解析失败次数；NXDOMAIN 属正常业务响应，不计。
     *
     * <p>与 {@link SlidingFailureStats} 的 60 秒滑动窗口独立双写：
     * 窗口值用于失败率，小时桶用于"最近 12 小时"折线与卡片累加值。</p>
     */
    public void recordFailure(FailureKind kind) {
        if (kind != FailureKind.NXDOMAIN) {
            failures.increment();
        }
    }

    public void recordCacheHit() {
        cacheRatio.recordHit();
    }

    public void recordCacheMiss() {
        cacheRatio.recordMiss();
    }

    /** 清空小时桶与缓存命中率桶（管理端"清除统计数据"）。 */
    public void clear() {
        queries.clear();
        blocked.clear();
        failures.clear();
        cacheRatio.clear();
    }

    /** 当前自然小时内的解析失败累加值（整点换槽重新起算）。 */
    public long currentHourFailures(long nowMillis) {
        return failures.currentCount(nowMillis);
    }

    /**
     * @param nowMillis 当前 wall clock 毫秒
     * @param nowSecond 当前单调时钟秒（QPS 槽基准）
     * @param qps       共享的秒级 QPS 环形缓冲
     */
    public HomeHistorySnapshot snapshot(long nowMillis, long nowSecond, SlidingQpsWindow qps) {
        long[] values = qps.perSecondHistory(nowSecond, SlidingQpsWindow.HISTORY_SECONDS);
        long nowEpochSecond = nowMillis / 1_000L;
        long startEpochSecond = nowEpochSecond - Math.max(values.length - 1L, 0L);
        // 小时级峰值 QPS：每小时一个"单小时指标"点，由秒槽按小时边界回算
        double[] peakValues = qps.hourlyPeakQps(nowSecond, nowEpochSecond, WINDOW_HOURS);
        long currentHour = nowEpochSecond / 3_600L;
        List<HomeHistorySnapshot.PeakPoint> peakPoints = new ArrayList<>(WINDOW_HOURS);
        for (int i = 0; i < WINDOW_HOURS; i++) {
            long hour = currentHour - (WINDOW_HOURS - 1 - i);
            peakPoints.add(new HomeHistorySnapshot.PeakPoint(hour * 3_600L, peakValues[i]));
        }
        return new HomeHistorySnapshot(
                nowMillis,
                WINDOW_HOURS,
                new HomeHistorySnapshot.QpsSeries(1, startEpochSecond, nowEpochSecond, values),
                queries.snapshot(nowMillis),
                blocked.snapshot(nowMillis),
                new HomeHistorySnapshot.CacheRatioSeries(CACHE_BUCKET_SECONDS,
                        cacheRatio.snapshot(nowMillis)),
                failures.snapshot(nowMillis),
                peakPoints);
    }

    /** 小时桶：12 个槽，槽内 LongAdder；跨小时 CAS 替换槽对象。 */
    private static final class HourlyCounter {
        private final LongSupplier epochMillis;
        private final int slotCount;
        private final AtomicReferenceArray<HourSlot> slots;

        HourlyCounter(LongSupplier epochMillis, int slotCount) {
            this.epochMillis = epochMillis;
            this.slotCount = slotCount;
            this.slots = new AtomicReferenceArray<>(slotCount);
            for (int i = 0; i < slotCount; i++) {
                slots.set(i, new HourSlot(Long.MIN_VALUE));
            }
        }

        void increment() {
            long hour = epochMillis.getAsLong() / HOUR_MILLIS;
            int index = Math.floorMod(hour, slotCount);
            for (int attempt = 0; attempt < 2; attempt++) {
                HourSlot slot = slots.get(index);
                if (slot.hour == hour) {
                    slot.count.increment();
                    return;
                }
                if (slot.hour < hour) {
                    HourSlot fresh = new HourSlot(hour);
                    if (slots.compareAndSet(index, slot, fresh)) {
                        fresh.count.increment();
                        return;
                    }
                }
            }
            // 极端 CAS 竞争下本次计数可能被丢弃（无阻塞）
        }

        /** 当前小时桶的累加值；槽未滚动到当前小时（本小时尚无记录）时为 0。 */
        long currentCount(long nowMillis) {
            long hour = nowMillis / HOUR_MILLIS;
            HourSlot slot = slots.get(Math.floorMod(hour, slotCount));
            return slot.hour == hour ? slot.count.sum() : 0L;
        }

        void clear() {
            for (int i = 0; i < slotCount; i++) {
                slots.set(i, new HourSlot(Long.MIN_VALUE));
            }
        }

        List<HomeHistorySnapshot.HistoryPoint> snapshot(long nowMillis) {
            long currentHour = nowMillis / HOUR_MILLIS;
            List<HomeHistorySnapshot.HistoryPoint> points = new ArrayList<>(slotCount);
            for (long hour = currentHour - slotCount + 1; hour <= currentHour; hour++) {
                HourSlot slot = slots.get(Math.floorMod(hour, slotCount));
                long count = slot.hour == hour ? slot.count.sum() : 0L;
                points.add(new HomeHistorySnapshot.HistoryPoint(hour * 3_600L, count));
            }
            return points;
        }
    }

    /** 缓存命中率桶：与其余非实时指标一致按小时一个槽，槽内 hits/misses 两个 LongAdder。 */
    private static final class CacheRatio {
        private final LongSupplier epochMillis;
        private final long bucketMillis;
        private final int slotCount;
        private final AtomicReferenceArray<CacheSlot> slots;

        CacheRatio(LongSupplier epochMillis, long bucketMillis, int slotCount) {
            this.epochMillis = epochMillis;
            this.bucketMillis = bucketMillis;
            this.slotCount = slotCount;
            this.slots = new AtomicReferenceArray<>(slotCount);
            for (int i = 0; i < slotCount; i++) {
                slots.set(i, new CacheSlot(Long.MIN_VALUE));
            }
        }

        void recordHit() {
            currentSlot().hits.increment();
        }

        void recordMiss() {
            currentSlot().misses.increment();
        }

        void clear() {
            for (int i = 0; i < slotCount; i++) {
                slots.set(i, new CacheSlot(Long.MIN_VALUE));
            }
        }

        private CacheSlot currentSlot() {
            long bucket = epochMillis.getAsLong() / bucketMillis;
            int index = Math.floorMod(bucket, slotCount);
            for (int attempt = 0; attempt < 2; attempt++) {
                CacheSlot slot = slots.get(index);
                if (slot.bucket == bucket) {
                    return slot;
                }
                if (slot.bucket < bucket) {
                    CacheSlot fresh = new CacheSlot(bucket);
                    if (slots.compareAndSet(index, slot, fresh)) {
                        return fresh;
                    }
                }
            }
            // 极端跨桶竞争：回退读当前槽，宁可丢弃本次计数也不阻塞查询线程。
            return slots.get(index);
        }

        List<HomeHistorySnapshot.CachePoint> snapshot(long nowMillis) {
            long currentBucket = nowMillis / bucketMillis;
            long bucketSeconds = bucketMillis / 1_000L;
            List<HomeHistorySnapshot.CachePoint> points = new ArrayList<>(slotCount);
            for (long bucket = currentBucket - slotCount + 1; bucket <= currentBucket; bucket++) {
                CacheSlot slot = slots.get(Math.floorMod(bucket, slotCount));
                long hits = slot.bucket == bucket ? slot.hits.sum() : 0L;
                long misses = slot.bucket == bucket ? slot.misses.sum() : 0L;
                Double rate = hits + misses == 0L ? null : (double) hits / (hits + misses);
                points.add(new HomeHistorySnapshot.CachePoint(bucket * bucketSeconds, rate, hits, misses));
            }
            return points;
        }
    }

    private static final class HourSlot {
        final long hour;
        final LongAdder count = new LongAdder();

        HourSlot(long hour) {
            this.hour = hour;
        }
    }

    private static final class CacheSlot {
        final long bucket;
        final LongAdder hits = new LongAdder();
        final LongAdder misses = new LongAdder();

        CacheSlot(long bucket) {
            this.bucket = bucket;
        }
    }
}