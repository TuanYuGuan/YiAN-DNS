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

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 低谷期重训练调度器测试（测试思路 2 主战场）：
 * 高峰强制挂起断言、5 分钟持续计时、迟滞状态机、原子热替换可见性、间隔纪律。
 * 全部用包可见的 {@code tick()/updateLowLoadWindow()/attemptTraining()} 直接驱动，
 * 虚拟时钟经共享的 {@code long[]} 推进，不依赖真实 sleep。
 */
class MlpRetrainingSchedulerTest {

    private static final long HOUR = 3_600_000L;
    private static final long BASE_MS = 1_765_000_000_000L;

    /** 可控环境：共享时钟 + 累计计数 + 采集器（采集器与调度器读同一时钟源）。 */
    private static final class Rig {
        long nowMs = BASE_MS;
        long total = 0L;
        final TimeSeriesCollector collector;

        Rig() {
            this.collector = new TimeSeriesCollector(() -> total, () -> nowMs, 0L);
        }

        /** 按秒推进采样（模拟 steady QPS）。 */
        void advanceSeconds(int seconds, long queriesPerSecond) {
            collector.tick(nowMs, total);   // 首拍/续拍建树
            for (int i = 0; i < seconds; i++) {
                nowMs += 1_000L;
                total += queriesPerSecond;
                collector.tick(nowMs, total);
            }
        }
    }

    /** 计次数据加载桩。 */
    private static final class CountingLoader implements MlpRetrainingScheduler.TrainingDataLoader {
        Map<Long, Long> data;
        int calls;

        CountingLoader(Map<Long, Long> data) {
            this.data = data;
        }

        @Override
        public Map<Long, Long> loadHourTrafficSince(long sinceHourBucket) {
            calls++;
            return data;
        }
    }

    /** 周期昼夜负载训练集：untilHour 往前 hours 个连续完整小时。 */
    private static Map<Long, Long> cyclicHistory(long untilHour, int hours) {
        Map<Long, Long> map = new LinkedHashMap<>();
        for (int back = hours; back >= 1; back--) {
            long h = untilHour - back;
            long phase = Math.floorMod(h, 24);
            map.put(h, phase >= 8 ? 1_800_000L : 600_000L);
        }
        return map;
    }

    private static MlpInferenceEngine freshEngine() throws IOException {
        return new MlpInferenceEngine(MlpModelLoader.loadDefault());
    }

    /**
     * 测试思路 2 核心断言：模拟高 QPS（> 容量×30%）——学习任务必须被强行挂起/跳过，
     * 模型引用原样不动，且定时 tick 路径连 SQLite 都不读。
     */
    @Test
    void highLoadForcesTrainingSkipAndKeepsModelIntact() throws IOException {
        Rig rig = new Rig();
        rig.advanceSeconds(300, 1_600L);                     // 1600 QPS > 5000×30%=1500
        assertEquals(1_600.0, rig.collector.averageQps(300), 40.0);

        MlpInferenceEngine engine = freshEngine();
        MlpModel before = engine.model();
        CountingLoader loader = new CountingLoader(cyclicHistory(rig.nowMs / HOUR, 340));
        MlpRetrainingScheduler scheduler = new MlpRetrainingScheduler(
                rig.collector, engine, loader, () -> 5_000.0, () -> rig.nowMs);

        // 手动触发也必须在入口被高峰挡下
        assertEquals(MlpRetrainingScheduler.Outcome.SKIPPED_HIGH_LOAD, scheduler.attemptTraining());
        assertSame(before, engine.model(), "高峰必须原样保留旧权重");
        assertFalse(scheduler.isLowLoadWindow());
        assertTrue(scheduler.getHighLoadSkipCount() >= 1);

        // 定时任务触发同样禁止：tick 后数据加载器一次都没被调用（磁盘 I/O 也未发生）
        scheduler.tick();
        scheduler.tick();
        assertEquals(0, loader.calls, "高峰期间连训练集读取都不允许发生");
        assertSame(before, engine.model());
    }

    /** 低谷必须"持续 5 分钟低于 10% 容量"才开窗：未满时长不开，中途回抬复位计时。 */
    @Test
    void lowLoadWindowRequiresSustainedFiveMinutes() throws IOException {
        Rig rig = new Rig();
        rig.advanceSeconds(10, 5L);                          // 先建树 + 少量低载采样
        MlpRetrainingScheduler scheduler = new MlpRetrainingScheduler(
                rig.collector, freshEngine(), null, () -> 5_000.0, () -> rig.nowMs);

        scheduler.updateLowLoadWindow();                     // 开始计时
        assertFalse(scheduler.isLowLoadWindow(), "计时起点拍不应立即开窗");

        rig.advanceSeconds(290, 5L);
        scheduler.updateLowLoadWindow();
        assertFalse(scheduler.isLowLoadWindow(), "300 秒未满不得进低谷（需求：持续>5分钟）");

        nowPastSustain(rig, scheduler);
        assertTrue(scheduler.isLowLoadWindow(), "跨过 5 分钟门槛必须进入低谷");
    }

    private static void nowPastSustain(Rig rig, MlpRetrainingScheduler scheduler) {
        rig.nowMs += 20_000L;
        rig.advanceSeconds(1, 0L);
        scheduler.updateLowLoadWindow();
    }

    /** 与生产循环同构地反复观测：以 10 秒步进推进低谷采样并复查状态机，直到开窗口（上限 40 轮）。 */
    private static void sitInLowLoadUntilWindowOpens(Rig rig, MlpRetrainingScheduler scheduler) {
        rig.advanceSeconds(2, 5L);
        int guard = 0;
        while (!scheduler.isLowLoadWindow() && guard++ < 40) {
            rig.advanceSeconds(10, 5L);
            scheduler.updateLowLoadWindow();
        }
        assertTrue(scheduler.isLowLoadWindow(), "持续 5 分钟以上低于 10% 容量必须开低谷窗口");
    }

    /** 迟滞：已进低谷后回抬到中间带（10%~30%）不退出；越过 30% 立即关闭窗口。 */
    @Test
    void hysteresisExitsOnlyAboveHighWaterMark() throws IOException {
        Rig rig = new Rig();
        MlpRetrainingScheduler scheduler = new MlpRetrainingScheduler(
                rig.collector, freshEngine(), null, () -> 5_000.0, () -> rig.nowMs);
        sitInLowLoadUntilWindowOpens(rig, scheduler);

        rig.advanceSeconds(300, 600L);                       // 中间带：500 < qps < 1500
        scheduler.updateLowLoadWindow();
        assertTrue(scheduler.isLowLoadWindow(), "中间带不得退出低谷（迟滞，退出线=30%）");

        rig.advanceSeconds(300, 1_600L);                     // 高峰：立即退出
        scheduler.updateLowLoadWindow();
        assertFalse(scheduler.isLowLoadWindow(), "越过 30% 容量必须立即关闭低谷窗口");
    }

    /** 低谷 + 足量历史 → TRAINED 且权重整体原子换引用；数据只读一次（间隔纪律生效）。 */
    @Test
    void lowLoadTrainsAndSwapsModelAtomically() throws IOException {
        Rig rig = new Rig();
        MlpInferenceEngine engine = freshEngine();
        MlpModel before = engine.model();
        CountingLoader loader = new CountingLoader(cyclicHistory(BASE_MS / HOUR + 80, 340));
        MlpRetrainingScheduler scheduler = new MlpRetrainingScheduler(
                rig.collector, engine, loader, () -> 5_000.0, () -> rig.nowMs);
        sitInLowLoadUntilWindowOpens(rig, scheduler);

        scheduler.tick();                                    // 开窗 + 间隔满足 → 自动训练
        assertEquals(MlpRetrainingScheduler.Outcome.TRAINED, scheduler.getLastOutcome());
        assertNotSame(before, engine.model(), "训练成功必须整体替换模型引用");
        assertEquals(1, loader.calls);
        assertTrue(scheduler.getLastTrainResult().samples() >= MlpRetrainingScheduler.MIN_TRAIN_SAMPLES);

        // 同一时钟位再 tick：6 小时间隔未满，不得重复读库训练
        scheduler.tick();
        assertEquals(1, loader.calls, "TRAIN_MIN_INTERVAL_MS 间隔纪律必须拦住连发训练");
    }

    /** 样本不足：跳过训练、模型不动。 */
    @Test
    void insufficientHistorySkipsWithoutModelChange() throws IOException {
        Rig rig = new Rig();
        MlpInferenceEngine engine = freshEngine();
        MlpModel before = engine.model();
        MlpRetrainingScheduler scheduler = new MlpRetrainingScheduler(
                rig.collector, engine,
                new CountingLoader(cyclicHistory(BASE_MS / HOUR + 80, 40)),
                () -> 5_000.0, () -> rig.nowMs);
        sitInLowLoadUntilWindowOpens(rig, scheduler);
        assertEquals(MlpRetrainingScheduler.Outcome.SKIPPED_INSUFFICIENT_DATA,
                scheduler.attemptTraining());
        assertSame(before, engine.model());
    }

    /** 存储缺失（纯内存降级）：返回 SKIPPED_NO_STORAGE，不炸不替换。 */
    @Test
    void missingStorageSkipsGracefully() throws IOException {
        Rig rig = new Rig();
        MlpInferenceEngine engine = freshEngine();
        MlpModel before = engine.model();
        MlpRetrainingScheduler scheduler = new MlpRetrainingScheduler(
                rig.collector, engine, null, () -> 5_000.0, () -> rig.nowMs);
        sitInLowLoadUntilWindowOpens(rig, scheduler);
        assertEquals(MlpRetrainingScheduler.Outcome.SKIPPED_NO_STORAGE, scheduler.attemptTraining());
        assertSame(before, engine.model());
    }

    /** 未到 5 分钟低谷：即便手动 attempt 也被非低谷闸口挡住（定时触发同样无效）。 */
    @Test
    void notYetLowLoadSkipsEvenWhenManuallyTriggered() throws IOException {
        Rig rig = new Rig();
        rig.advanceSeconds(30, 5L);                          // QPS 低但计时不足
        MlpInferenceEngine engine = freshEngine();
        MlpModel before = engine.model();
        CountingLoader loader = new CountingLoader(cyclicHistory(rig.nowMs / HOUR, 340));
        MlpRetrainingScheduler scheduler = new MlpRetrainingScheduler(
                rig.collector, engine, loader, () -> 5_000.0, () -> rig.nowMs);
        assertEquals(MlpRetrainingScheduler.Outcome.SKIPPED_NOT_LOW_YET, scheduler.attemptTraining());
        assertSame(before, engine.model());
        assertEquals(0, loader.calls);
    }

    /** Trainer 中断契约：abort 探针置真时训练在轮间断开并返回 null（调用方不得替换模型）。 */
    @Test
    void trainerHonoursAbortProbe() throws IOException {
        MlpModel base = MlpModelLoader.loadDefault();
        long until = BASE_MS / HOUR;
        Map<Long, Long> rows = cyclicHistory(until, 340);
        TrainingDataBuilder.Dataset dataset = TrainingDataBuilder.build(
                base, rows, until, 48, base.labelMax());
        assertNotNull(dataset);
        BooleanSupplier alwaysAbort = () -> true;
        assertNull(MlpOnlineTrainer.train(base, dataset.xs(), dataset.ys(), alwaysAbort),
                "中断探针必须在轮间生效并放弃本轮结果");
    }

    /** 训练集构建与线上一致：样本数与周期负载对齐（同特征管线自检）。 */
    @Test
    void trainingDatasetShape() throws IOException {
        MlpModel base = MlpModelLoader.loadDefault();
        long until = BASE_MS / HOUR;
        TrainingDataBuilder.Dataset dataset = TrainingDataBuilder.build(
                base, cyclicHistory(until, 340), until, 48, base.labelMax());
        assertNotNull(dataset);
        assertEquals(MlpModel.INPUT_SIZE, dataset.xs()[0].length);
        for (float y : dataset.ys()) {
            assertTrue(y >= 0.0f && y <= 1.0f, "标签必须归一化在 [0,1]");
        }
        for (float[] row : dataset.xs()) {
            for (float v : row) {
                assertTrue(v >= 0.0f && v <= 1.0f, "特征必须 Min-Max 在 [0,1]");
            }
        }
    }
}