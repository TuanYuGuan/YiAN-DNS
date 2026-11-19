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

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 峰值 QPS：必须捕获最近 1 小时内的分钟窗口尖峰，而不是瞬时值或全局累计值；
 * 启动至今峰值（lifetime）为卡片主值，窗口滑出后必须保持不降。
 */
class SlidingQpsWindowTest {

    private static final long START_SECONDS = 1_000L;
    private final AtomicLong clock = new AtomicLong(START_SECONDS * 1_000_000_000L);

    @Test
    void 峰值取自最近一小时最高的一分钟平均QPS() {
        SlidingQpsWindow window = new SlidingQpsWindow(clock::get);

        // 最近一分钟：每秒 2 次，共 120 次 → 2 QPS
        for (long second = 941; second <= 1_000; second++) {
            atSecond(window, second, 2);
        }
        // 上一分钟：每秒 10 次，共 600 次 → 10 QPS
        for (long second = 881; second <= 940; second++) {
            atSecond(window, second, 10);
        }

        clock.set(START_SECONDS * 1_000_000_000L);

        assertEquals(10.0, window.peakMinuteQps(), 0.0001,
                "峰值必须是最近 1 小时内最高的分钟平均 QPS");
        assertEquals(120, window.totalInLastSeconds(60));
        assertEquals(120, window.queriesInFailureWindow());
    }

    @Test
    void 短时尖峰在发生的当下即可被捕获() {
        SlidingQpsWindow window = new SlidingQpsWindow(clock::get);

        // 空载 1 分钟后，突然在最近 10 秒内每秒 300 次；该 60 秒窗口总计数 3000 → 50 QPS
        for (long second = 941; second <= 950; second++) {
            atSecond(window, second, 300);
        }
        clock.set(START_SECONDS * 1_000_000_000L);

        assertEquals(50.0, window.peakMinuteQps(), 0.0001,
                "未满一分钟的最近窗口也应参与峰值比较，突发尖峰不能等到整分钟结束");
    }

    @Test
    void 超过一小时的窗口不参与峰值() {
        SlidingQpsWindow window = new SlidingQpsWindow(clock::get);
        atSecond(window, 100, 600);
        clock.set((START_SECONDS + 3_600) * 1_000_000_000L);

        assertEquals(0.0, window.peakMinuteQps(), 0.0001,
                "一小时之前的窗口必须被环形缓冲淘汰");
        assertEquals(0, window.totalInLastSeconds(60));
    }

    @Test
    void 启动至今峰值在一小时窗口回落后保持不降() {
        SlidingQpsWindow window = new SlidingQpsWindow(clock::get);

        // 第一分钟每秒 10 次 → 600/60 = 10 QPS
        for (long second = 941; second <= 1_000; second++) {
            atSecond(window, second, 10);
        }
        clock.set(START_SECONDS * 1_000_000_000L);
        assertEquals(10.0, window.peakMinuteQps(), 0.0001);
        assertEquals(10.0, window.lifetimePeakQps(START_SECONDS), 0.0001);

        // 推进 1 小时：1 小时窗口峰值回落，启动至今峰值必须保持
        long later = START_SECONDS + 3_600;
        clock.set(later * 1_000_000_000L);
        assertEquals(0.0, window.peakMinuteQps(later), 0.0001,
                "一小时前的尖峰已滑出 1 小时窗口");
        assertEquals(10.0, window.lifetimePeakQps(later), 0.0001,
                "启动至今峰值是卡片主值，不得随窗口滑出下降");
    }

    @Test
    void 环形缓冲淘汰后启动至今峰值仍由累计计数器保留() {
        SlidingQpsWindow window = new SlidingQpsWindow(clock::get);
        for (long second = 941; second <= 1_000; second++) {
            atSecond(window, second, 10);
        }
        assertEquals(10.0, window.lifetimePeakQps(START_SECONDS), 0.0001);

        // 推进 13 小时：数据已滑出 12 小时环形缓冲，峰值仍须保持
        long later = START_SECONDS + 13 * 3_600;
        assertEquals(10.0, window.lifetimePeakQps(later), 0.0001,
                "缓冲淘汰后峰值由 lifetimePeakCount 永久保留");
    }

    @Test
    void 并发记录同一秒不丢计数() throws Exception {
        SlidingQpsWindow window = new SlidingQpsWindow(clock::get);
        int threads = 8;
        int perThread = 2_000;
        Thread[] workers = new Thread[threads];
        for (int i = 0; i < threads; i++) {
            workers[i] = Thread.ofVirtual().start(() -> {
                for (int j = 0; j < perThread; j++) {
                    window.recordQuery();
                }
            });
        }
        for (Thread worker : workers) {
            worker.join(10_000);
        }

        assertEquals((long) threads * perThread, window.totalInLastSeconds(60));
        assertTrue(window.peakMinuteQps() > 0);
    }

    private void atSecond(SlidingQpsWindow window, long second, int times) {
        clock.set(second * 1_000_000_000L);
        for (int i = 0; i < times; i++) {
            window.recordQuery();
        }
    }
}