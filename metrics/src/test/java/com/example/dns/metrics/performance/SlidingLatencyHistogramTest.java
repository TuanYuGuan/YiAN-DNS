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

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 延迟直方图：分桶分位数、500ms+ 长尾、60 秒窗口滚动淘汰与并发写入。
 */
class SlidingLatencyHistogramTest {

    private static final long START_NANOS = 1_000_000_000_000L;
    private static final long ONE_MILLI = 1_000_000L;

    private final AtomicLong clock = new AtomicLong(START_NANOS);

    @Test
    void 分位数从分桶直方图计算且不保存全量样本() {
        SlidingLatencyHistogram histogram = new SlidingLatencyHistogram(clock::get);

        // 500 个 0.5ms、450 个 5ms、49 个 30ms、1 个 600ms
        record(histogram, 500_000L, 500);
        record(histogram, 5 * ONE_MILLI, 450);
        record(histogram, 30 * ONE_MILLI, 49);
        record(histogram, 600 * ONE_MILLI, 1);

        LatencyPercentiles percentiles = histogram.percentiles();

        assertEquals(1_000, percentiles.samples());
        assertTrue(percentiles.p50Ms() >= 0.25 && percentiles.p50Ms() <= 1.0,
                "P50 应落在 0-1ms 桶");
        assertTrue(percentiles.p95Ms() >= 5.0 && percentiles.p95Ms() <= 10.0,
                "P95 应落在 5-10ms 桶（桶内插值可能恰好等于上界）");
        assertTrue(percentiles.p99Ms() >= 20.0 && percentiles.p99Ms() <= 50.0,
                "P99 应落在 20-50ms 桶或更高");
    }

    @Test
    void 超过500ms的极端样本使用真实最大值而不是截断在500ms() {
        SlidingLatencyHistogram histogram = new SlidingLatencyHistogram(clock::get);
        record(histogram, 600 * ONE_MILLI, 100);

        LatencyPercentiles percentiles = histogram.percentiles();

        assertEquals(100, percentiles.samples());
        assertTrue(percentiles.p50Ms() >= 500.0 && percentiles.p50Ms() <= 600.0,
                "最后一桶应使用窗口内真实最大值作为上界");
        assertTrue(percentiles.p999Ms() >= 500.0 && percentiles.p999Ms() <= 600.0);
    }

    @Test
    void 六十秒窗口滚动淘汰旧样本() {
        SlidingLatencyHistogram histogram = new SlidingLatencyHistogram(clock::get);
        record(histogram, 2 * ONE_MILLI, 10);
        assertEquals(10, histogram.percentiles().samples());

        clock.addAndGet(61_000_000_000L);

        assertEquals(0, histogram.percentiles().samples(),
                "61 秒前的样本必须被滚动淘汰");
        assertEquals(-1.0, histogram.percentiles().p50Ms(),
                "无样本时返回 -1 以区别于真实 0ms");
    }

    @Test
    void 并发记录不丢同秒样本() throws Exception {
        SlidingLatencyHistogram histogram = new SlidingLatencyHistogram(clock::get);
        int threads = 8;
        int perThread = 2_000;
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        for (int i = 0; i < threads; i++) {
            Thread.ofVirtual().start(() -> {
                try {
                    start.await();
                    for (int j = 0; j < perThread; j++) {
                        histogram.recordNanos(ONE_MILLI);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            });
        }
        start.countDown();
        assertTrue(done.await(10, TimeUnit.SECONDS), "并发记录应在 10 秒内完成");

        assertEquals((long) threads * perThread, histogram.percentiles().samples());
    }

    private static void record(SlidingLatencyHistogram histogram, long nanos, int times) {
        for (int i = 0; i < times; i++) {
            histogram.recordNanos(nanos);
        }
    }
}