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

import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;

/**
 * 最近 60 秒的延迟直方图：按秒分桶滚动淘汰，每秒桶内使用 11 个对数分桶。
 *
 * <p>设计约束：</p>
 * <ul>
 *   <li>热路径只做一次 volatile 读 + 一次 LongAdder.increment，不使用锁；</li>
 *   <li>分桶边界单位为微秒，覆盖 0-1ms 到 500ms+ 的长尾；</li>
 *   <li>P50/P95/P99/P999 在快照读取时累加 60×11 个桶（O(桶数)），不保存全量耗时。</li>
 * </ul>
 *
 * <p>秒切换采用 CAS 替换整个秒桶。极端边界（正好跨秒的 1~2 条样本）可能落到
 * 已被替换的旧桶而不计入窗口，属于有意取舍：保证热路径无锁且不阻塞查询线程。</p>
 */
public final class SlidingLatencyHistogram {

    /** 窗口长度：最近 60 秒。 */
    public static final int WINDOW_SECONDS = 60;

    /** 分桶上界（微秒）：[0,1),[1,2),[2,3),[3,5),[5,10),[10,20),[20,50),[50,100),[100,200),[200,500),[500,+∞)。 */
    private static final long[] UPPER_BOUNDS_US = {
            1_000L, 2_000L, 3_000L, 5_000L, 10_000L, 20_000L, 50_000L, 100_000L, 200_000L, 500_000L
    };

    private static final int BUCKET_COUNT = UPPER_BOUNDS_US.length + 1;

    private final AtomicReferenceArray<SecondBucket> buckets = new AtomicReferenceArray<>(WINDOW_SECONDS);
    private final LongSupplier nanoClock;

    public SlidingLatencyHistogram() {
        this(System::nanoTime);
    }

    public SlidingLatencyHistogram(LongSupplier nanoClock) {
        this.nanoClock = nanoClock;
        long staleSecond = Long.MIN_VALUE;
        for (int i = 0; i < WINDOW_SECONDS; i++) {
            buckets.set(i, new SecondBucket(staleSecond));
        }
    }

    /** 记录一次耗时（纳秒）。 */
    public void recordNanos(long elapsedNanos) {
        long elapsedUs = Math.max(0L, elapsedNanos / 1_000L);
        int bucket = bucketFor(elapsedUs);
        long second = currentSecond();
        int index = Math.floorMod(second, WINDOW_SECONDS);

        // 最多重试两次：正常情况下第一次即可拿到当前秒桶；跨秒瞬间由 CAS 替换后再次读取。
        for (int attempt = 0; attempt < 2; attempt++) {
            SecondBucket slot = buckets.get(index);
            if (slot.second == second) {
                slot.counts[bucket].increment();
                slot.updateMax(elapsedUs);
                return;
            }
            if (slot.second < second) {
                SecondBucket fresh = new SecondBucket(second);
                if (buckets.compareAndSet(index, slot, fresh)) {
                    fresh.counts[bucket].increment();
                    fresh.updateMax(elapsedUs);
                    return;
                }
            }
        }
    }

    /** 清空 60 秒直方图（管理端"清除统计数据"）。 */
    public void clear() {
        long staleSecond = Long.MIN_VALUE;
        for (int i = 0; i < WINDOW_SECONDS; i++) {
            buckets.set(i, new SecondBucket(staleSecond));
        }
    }

    /** 计算窗口内的分位数；无样本时返回 {@link LatencyPercentiles#EMPTY}。 */
    public LatencyPercentiles percentiles() {
        return percentiles(currentSecond());
    }

    /** 使用指定快照时间基准计算窗口分位数。 */
    public LatencyPercentiles percentiles(long nowSecond) {
        long windowStart = nowSecond - WINDOW_SECONDS + 1;
        long[] counts = new long[BUCKET_COUNT];
        long samples = 0L;
        long maxUs = 0L;

        for (int i = 0; i < WINDOW_SECONDS; i++) {
            SecondBucket slot = buckets.get(i);
            if (slot.second < windowStart || slot.second > nowSecond) {
                continue;
            }
            for (int b = 0; b < BUCKET_COUNT; b++) {
                long value = slot.counts[b].sum();
                counts[b] += value;
            }
            long slotSamples = slot.sampleCount();
            samples += slotSamples;
            maxUs = Math.max(maxUs, slot.maxUs.get());
        }

        if (samples == 0L) {
            return LatencyPercentiles.EMPTY;
        }
        long effectiveMaxUs = Math.max(maxUs, UPPER_BOUNDS_US[UPPER_BOUNDS_US.length - 1] + 1);
        return new LatencyPercentiles(
                percentileMs(counts, samples, 0.50, effectiveMaxUs),
                percentileMs(counts, samples, 0.95, effectiveMaxUs),
                percentileMs(counts, samples, 0.99, effectiveMaxUs),
                percentileMs(counts, samples, 0.999, effectiveMaxUs),
                samples);
    }

    /** 只统计样本数，供内部聚合使用。 */
    public long samples() {
        return samples(currentSecond());
    }

    /** 使用指定快照时间基准统计窗口内样本数。 */
    public long samples(long nowSecond) {
        long windowStart = nowSecond - WINDOW_SECONDS + 1;
        long samples = 0L;
        for (int i = 0; i < WINDOW_SECONDS; i++) {
            SecondBucket slot = buckets.get(i);
            if (slot.second >= windowStart && slot.second <= nowSecond) {
                samples += slot.sampleCount();
            }
        }
        return samples;
    }

    private long currentSecond() {
        return nanoClock.getAsLong() / 1_000_000_000L;
    }

    private static int bucketFor(long elapsedUs) {
        for (int i = 0; i < UPPER_BOUNDS_US.length; i++) {
            if (elapsedUs < UPPER_BOUNDS_US[i]) {
                return i;
            }
        }
        return BUCKET_COUNT - 1;
    }

    /**
     * 从直方图累加值估算分位数：目标排名落在桶内时按桶内均匀分布线性插值。
     * 最后一桶（500ms+）使用窗口内真实最大值作为上界，避免长尾被截断在 500ms。
     */
    private static double percentileMs(long[] counts, long samples, double percentile, long maxUs) {
        long target = (long) Math.ceil(percentile * samples);
        if (target < 1L) {
            target = 1L;
        }
        long cumulative = 0L;
        for (int i = 0; i < BUCKET_COUNT; i++) {
            long count = counts[i];
            if (count <= 0L) {
                continue;
            }
            if (cumulative + count >= target) {
                long lowerUs = i == 0 ? 0L : UPPER_BOUNDS_US[i - 1];
                long upperUs = i == BUCKET_COUNT - 1
                        ? Math.max(maxUs, UPPER_BOUNDS_US[UPPER_BOUNDS_US.length - 1])
                        : UPPER_BOUNDS_US[i];
                double fraction = (double) (target - cumulative) / count;
                double estimatedUs = lowerUs + (upperUs - lowerUs) * fraction;
                return estimatedUs / 1_000.0;
            }
            cumulative += count;
        }
        return maxUs / 1_000.0;
    }

    private static final class SecondBucket {
        final long second;
        final LongAdder[] counts = new LongAdder[BUCKET_COUNT];
        final AtomicLong maxUs = new AtomicLong(0L);

        SecondBucket(long second) {
            this.second = second;
            for (int i = 0; i < BUCKET_COUNT; i++) {
                counts[i] = new LongAdder();
            }
        }

        long sampleCount() {
            long sum = 0L;
            for (LongAdder count : counts) {
                sum += count.sum();
            }
            return sum;
        }

        void updateMax(long elapsedUs) {
            long current = maxUs.get();
            while (elapsedUs > current) {
                if (maxUs.compareAndSet(current, elapsedUs)) {
                    return;
                }
                current = maxUs.get();
            }
        }
    }
}