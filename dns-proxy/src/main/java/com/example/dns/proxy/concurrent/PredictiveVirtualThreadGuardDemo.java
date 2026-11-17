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

package com.example.dns.proxy.concurrent;

import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * {@link PredictiveVirtualThreadGuard} 的最小使用示例。
 *
 * <p>示例持续提交“模拟 I/O”任务，打印每秒预测快照；闸门满载时
 * {@link RejectedExecutionException} 会在创建虚拟线程之前抛出。</p>
 */
public final class PredictiveVirtualThreadGuardDemo {

    public static void main(String[] args) throws Exception {
        final int maxVirtualThreads = 256;

        try (PredictiveVirtualThreadGuard guard =
                     new PredictiveVirtualThreadGuard(maxVirtualThreads, 8, 8.0)) {

            final AtomicBoolean producing = new AtomicBoolean(true);
            final AtomicInteger submitted = new AtomicInteger();

            // 生产者使用虚拟线程，模拟持续到达的网络请求。
            final Thread producer = Thread.ofVirtual().name("demo-producer").start(() -> {
                while (producing.get() && submitted.get() < 2_000) {
                    final int taskId = submitted.incrementAndGet();
                    try {
                        guard.executeTask(() -> {
                            try {
                                // 模拟 80ms 的阻塞 I/O。
                                Thread.sleep(80);
                            } catch (InterruptedException interrupted) {
                                Thread.currentThread().interrupt();
                            }
                        });
                    } catch (RejectedExecutionException rejected) {
                        // 闸门已满：任务被快速丢弃，未创建虚拟线程。
                    }
                    try {
                        Thread.sleep(5);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            });

            for (int second = 1; second <= 8; second++) {
                Thread.sleep(1_000);
                final CapacityForecast forecast = guard.forecast();
                System.out.printf(
                        "t=%ds load=%d ema=%.3f v=%.3f a=%.3f jerk=%.3f sigma=%.3f "
                                + "noise=%s predict=%.3f M=%.3f Rbound=%.3f safety=%.3f "
                                + "target=%d permits=%d active=%d admitted=%d rejected=%d%n",
                        second,
                        forecast.observedLoad(),
                        forecast.ema(),
                        forecast.velocity(),
                        forecast.acceleration(),
                        forecast.jerk(),
                        forecast.standardDeviation(),
                        forecast.noiseDominated(),
                        forecast.predictedLoad(),
                        forecast.effectiveMaxJerk(),
                        forecast.lagrangeErrorBound(),
                        forecast.safetyThreshold(),
                        forecast.targetPermits(),
                        guard.availablePermits(),
                        guard.activeVirtualThreads(),
                        guard.admittedTasks(),
                        guard.rejectedTasks());
            }

            producing.set(false);
            producer.join(2_000);
        }

        System.out.println("Guard 已关闭，后台采样器已停止。");
    }

    private PredictiveVirtualThreadGuardDemo() {
    }
}