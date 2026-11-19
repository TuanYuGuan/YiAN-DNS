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

import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;

/**
 * 最近 60 秒的解析失败分类计数：按秒分桶滚动淘汰，三类各自独立累加。
 *
 * <p>失败口径：SERVFAIL / REFUSED / 网络层异常（UPSTREAM_TIMEOUT、UPSTREAM_FAILURE）
 * 计入失败；NXDOMAIN 视为正常业务响应，只单列观察，不计入失败总数。
 * 所有计数使用无锁秒桶，避免失败风暴时在查询线程上产生锁竞争。</p>
 *
 * <p><b>时间基准：</b>失败必须记录到查询的<b>入口秒</b>（由
 * {@link SlidingQpsWindow#recordQuery()} 返回），而不是响应完成秒。
 * 这样同一条查询的失败数与分母查询数永远落在同一个秒桶，
 * 窗口滚动时不会出现“失败数比总查询数还多”的 100.025% 现象。</p>
 */
public final class SlidingFailureStats {

    public static final int WINDOW_SECONDS = 60;

    private final LongSupplier nanoClock;
    private final CategoryCounter upstream = new CategoryCounter();
    private final CategoryCounter refused = new CategoryCounter();
    private final CategoryCounter nxdomain = new CategoryCounter();

    public SlidingFailureStats() {
        this(System::nanoTime);
    }

    public SlidingFailureStats(LongSupplier nanoClock) {
        this.nanoClock = nanoClock;
    }

    /** 兼容入口：未提供查询入口秒时按当前秒记录（仅用于旧调用方/测试）。 */
    public void record(FailureKind kind) {
        record(kind, currentSecond());
    }

    /**
     * 按查询入口秒记录失败。
     *
     * @param kind          失败类型；null 被忽略
     * @param querySecond   查询进入网关时的秒（{@link SlidingQpsWindow#recordQuery()} 的返回值）
     */
    public void record(FailureKind kind, long querySecond) {
        if (kind == null) {
            return;
        }
        switch (kind) {
            case UPSTREAM -> upstream.increment(querySecond);
            case REFUSED -> refused.increment(querySecond);
            case NXDOMAIN -> nxdomain.increment(querySecond);
        }
    }

    /** 兼容入口：使用当前秒作为快照窗口基准。 */
    public FailuresSnapshot snapshot(long totalQueries) {
        return snapshot(totalQueries, currentSecond());
    }

    /**
     * @param totalQueries 同窗口总查询数（失败率分母）
     * @param nowSecond    快照统一时间基准，必须与分母窗口使用同一个秒
     */
    public FailuresSnapshot snapshot(long totalQueries, long nowSecond) {
        long upstreamCount = upstream.sum(nowSecond);
        long refusedCount = refused.sum(nowSecond);
        long nxdomainCount = nxdomain.sum(nowSecond);
        // NXDOMAIN 是正常业务响应，不计入解析失败总数。
        long total = upstreamCount + refusedCount;
        double rate = totalQueries <= 0L
                ? 0.0
                : Math.min(1.0, (double) total / totalQueries);
        return new FailuresSnapshot(total, upstreamCount, refusedCount, nxdomainCount,
                rate, WINDOW_SECONDS);
    }

    /** 清空三类失败窗口（管理端"清除统计数据"）。 */
    public void clear() {
        upstream.clear();
        refused.clear();
        nxdomain.clear();
    }

    private long currentSecond() {
        return nanoClock.getAsLong() / 1_000_000_000L;
    }

    private static final class CategoryCounter {
        private static final int SLOT_COUNT = WINDOW_SECONDS;
        private final AtomicReferenceArray<SecondCounter> slots = new AtomicReferenceArray<>(SLOT_COUNT);

        CategoryCounter() {
            long staleSecond = Long.MIN_VALUE;
            for (int i = 0; i < SLOT_COUNT; i++) {
                slots.set(i, new SecondCounter(staleSecond));
            }
        }

        void increment(long second) {
            int index = Math.floorMod(second, SLOT_COUNT);
            for (int attempt = 0; attempt < 2; attempt++) {
                SecondCounter slot = slots.get(index);
                if (slot.second == second) {
                    slot.count.increment();
                    return;
                }
                if (slot.second < second) {
                    SecondCounter fresh = new SecondCounter(second);
                    if (slots.compareAndSet(index, slot, fresh)) {
                        fresh.count.increment();
                        return;
                    }
                }
            }
        }

        void clear() {
            long staleSecond = Long.MIN_VALUE;
            for (int i = 0; i < SLOT_COUNT; i++) {
                slots.set(i, new SecondCounter(staleSecond));
            }
        }

        long sum(long now) {
            long from = now - SLOT_COUNT + 1;
            long sum = 0L;
            for (long second = from; second <= now; second++) {
                int index = Math.floorMod(second, SLOT_COUNT);
                SecondCounter slot = slots.get(index);
                if (slot.second == second) {
                    sum += slot.count.sum();
                }
            }
            return sum;
        }
    }

    private static final class SecondCounter {
        final long second;
        final LongAdder count = new LongAdder();

        SecondCounter(long second) {
            this.second = second;
        }
    }
}