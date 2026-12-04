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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * labelMax 自适应校准测试（输出要求 4 的五组场景）：
 * 冷启动逐拍刷新、第 4 天冻结、第 10 天滚动校正落库、重启恢复、异常兜底；
 * 外加推理端"同拍同尺自洽"联动用例。时钟与数据源全部受控，无 sleep 依赖。
 */
class CalibrationEngineTest {

    private static final long HOUR = 3_600_000L;

    /** 可编程桩：元数据落内存 Map（跨实例共享即模拟重启可见），聚合视图逐拍外部设置。 */
    private static final class StubSource implements CalibrationEngine.CalibrationSource {
        final Map<String, Double> metas = new LinkedHashMap<>();
        CalibrationEngine.MetricsPredictView view;
        boolean writesFail;
        int aggregateCalls;

        @Override
        public CalibrationEngine.MetricsPredictView aggregateHourTrafficSince(long sinceHour) {
            aggregateCalls++;
            return view;
        }

        @Override
        public Double readMeta(String key) {
            return metas.get(key);
        }

        @Override
        public void writeMeta(String key, double value, long nowMs) {
            if (writesFail) {
                throw new IllegalStateException("模拟存储写失败");
            }
            metas.put(key, value);
        }
    }

    private static CalibrationEngine.MetricsPredictView agg(long rows, double max, double mean) {
        return new CalibrationEngine.MetricsPredictView(rows, max, mean);
    }

    /** 场景 1：冷启动前 72h，每次计算都按 72h 窗口峰值刷新极值（可升可降，未锁定）。 */
    @Test
    void coldStartUpdatesLabelMaxEveryTick() {
        long[] clock = {0L};
        StubSource stub = new StubSource();
        CalibrationEngine calib =
                new CalibrationEngine(5_000_000L, stub, () -> clock[0]);
        calib.restoreFromStore();
        assertEquals(0L, calib.historyStartMs());

        stub.view = agg(100, 200_000, 150_000);
        clock[0] = HOUR;
        assertEquals(CalibrationEngine.Action.COLD_REFRESHED, calib.refreshIfNeeded());
        assertEquals(300_000.0f, calib.currentLabelMax(), 0.5f, "200k×1.5");
        assertEquals(300_000.0, stub.metas.get(CalibrationEngine.META_KEY_LABEL_MAX));

        // 尖峰抬升 → 逐拍跟随（未锁定）
        stub.view = agg(100, 400_000, 150_000);
        clock[0] += HOUR;
        assertEquals(CalibrationEngine.Action.COLD_REFRESHED, calib.refreshIfNeeded());
        assertEquals(600_000.0f, calib.currentLabelMax(), 0.5f);

        // 窗口滑动峰值回落 → 极值同步下调（"此阶段不锁定极值"的硬证据）
        stub.view = agg(100, 100_000, 90_000);
        clock[0] += HOUR;
        assertEquals(CalibrationEngine.Action.COLD_REFRESHED, calib.refreshIfNeeded());
        assertEquals(150_000.0f, calib.currentLabelMax(), 0.5f);

        // 峰值过低走 10000 兜底（防除零）
        stub.view = agg(100, 0, 0);
        clock[0] += HOUR;
        assertEquals(CalibrationEngine.Action.COLD_REFRESHED, calib.refreshIfNeeded());
        assertEquals(10_000.0f, calib.currentLabelMax(), 0.0f);

        // 封口行数不足：不刷新、不落库
        stub.view = agg(CalibrationEngine.MIN_COLD_ROWS - 1, 900_000, 500_000);
        clock[0] += HOUR;
        assertEquals(CalibrationEngine.Action.COLD_INSUFFICIENT_DATA, calib.refreshIfNeeded());
        assertEquals(10_000.0f, calib.currentLabelMax(), 0.0f);
    }

    /** 场景 2：满 72h（第 4 天）触发首次冻结——之后冷启动尖峰不再影响极值。 */
    @Test
    void freezesAtEndOfColdStart() {
        long[] clock = {0L};
        StubSource stub = new StubSource();
        CalibrationEngine calib = new CalibrationEngine(5_000_000L, stub, () -> clock[0]);
        calib.restoreFromStore();
        stub.view = agg(72, 500_000, 300_000);
        clock[0] = 71 * HOUR;
        assertEquals(CalibrationEngine.Action.COLD_REFRESHED, calib.refreshIfNeeded());
        assertEquals(750_000.0f, calib.currentLabelMax(), 0.5f);

        clock[0] = 72 * HOUR;
        assertEquals(CalibrationEngine.Action.FROZEN, calib.refreshIfNeeded());
        assertTrue(calib.isCalibrated());
        assertEquals(259_200_000L, calib.lastCalibrationTimeMs());
        assertEquals(259_200_000.0,
                stub.metas.get(CalibrationEngine.META_KEY_LAST_CALIBRATION_TIME));
        // 冻结保持极值=冻结前最后一拍且已落盘
        assertEquals(750_000.0, stub.metas.get(CalibrationEngine.META_KEY_LABEL_MAX));

        // 冻结后窗口再出尖峰：不动
        stub.view = agg(96, 99_000_000, 900_000);
        clock[0] = 73 * HOUR;
        assertEquals(CalibrationEngine.Action.ROLLING_NOT_DUE, calib.refreshIfNeeded());
        assertEquals(750_000.0f, calib.currentLabelMax(), 0.5f);
    }

    /** 场景 3：冻结+168h（第 10 天）触发滚动校正，新极值 = 过去 7 天均值 ×3 并落库；
     *  数据不足时沿用旧极值不推进计时、下拍重试。 */
    @Test
    void rollingCorrectionAtDayTenPersistsNewMax() {
        long[] clock = {0L};
        StubSource stub = new StubSource();
        CalibrationEngine calib = new CalibrationEngine(5_000_000L, stub, () -> clock[0]);
        calib.restoreFromStore();
        stub.view = agg(72, 500_000, 300_000);
        clock[0] = 73 * HOUR;
        assertEquals(CalibrationEngine.Action.FROZEN, calib.refreshIfNeeded());
        long frozenAt = calib.lastCalibrationTimeMs();

        // 第 10 天：均值 2M → 极值 6M
        stub.view = agg(168, 3_000_000, 2_000_000);
        clock[0] = frozenAt + 168 * HOUR + 1;
        assertEquals(CalibrationEngine.Action.ROLLING_APPLIED, calib.refreshIfNeeded());
        assertEquals(6_000_000.0f, calib.currentLabelMax(), 1.0f);
        assertEquals(clock[0] + 0.0, stub.metas.get(CalibrationEngine.META_KEY_LAST_CALIBRATION_TIME));
        assertEquals(6_000_000.0, stub.metas.get(CalibrationEngine.META_KEY_LABEL_MAX));
        long firstRolling = calib.lastCalibrationTimeMs();

        // 距上次校正不足 7 天：静默
        clock[0] = firstRolling + HOUR;
        assertEquals(CalibrationEngine.Action.ROLLING_NOT_DUE, calib.refreshIfNeeded());

        // 满 7 天但断电丢数据（行数不足）：沿用 6M、不推进计时
        stub.view = agg(CalibrationEngine.MIN_ROLLING_ROWS - 1, 8_000_000, 4_000_000);
        clock[0] = firstRolling + 168 * HOUR + 60_000L;
        assertEquals(CalibrationEngine.Action.ROLLING_DEFERRED, calib.refreshIfNeeded());
        assertEquals(6_000_000.0f, calib.currentLabelMax(), 1.0f);
        assertEquals(firstRolling, calib.lastCalibrationTimeMs());

        // 数据补回：下一拍自动重试成功
        stub.view = agg(168, 8_000_000, 1_000_000);
        clock[0] += HOUR;
        assertEquals(CalibrationEngine.Action.ROLLING_APPLIED, calib.refreshIfNeeded());
        assertEquals(3_000_000.0f, calib.currentLabelMax(), 1.0f, "Mean×3.0=3M");
    }

    /** 场景 4：系统重启——从 SQLite 元数据恢复极值与计时，绝不重新走 3 天冷启动。 */
    @Test
    void restartRecoversLabelMaxAndTimingFromStore() {
        // 真实 epoch 起点：引擎契约把 ≤0 视为"历史起点无效"（epoch 0=1970 无业务意义），
        // 测试若从 0 起钟会合法地触发"覆写起点"路径，掩盖重启断言
        long[] clock = {1_765_000_000_000L};
        StubSource stub = new StubSource();
        CalibrationEngine first = new CalibrationEngine(5_000_000L, stub, () -> clock[0]);
        first.restoreFromStore();
        stub.view = agg(72, 500_000, 300_000);
        clock[0] += 72 * HOUR;
        first.refreshIfNeeded();                          // FROZEN
        stub.view = agg(168, 3_000_000, 2_000_000);
        clock[0] += 168 * HOUR + 1;
        first.refreshIfNeeded();                          // ROLLING_APPLIED → 6M
        long persistedCalibTime = first.lastCalibrationTimeMs();
        long persistedHistoryStart = first.historyStartMs();

        // 新实例（模拟重启）：fallback 5M 必须被库中 6M 覆盖
        CalibrationEngine second = new CalibrationEngine(5_000_000L, stub, () -> clock[0]);
        second.restoreFromStore();
        assertEquals(6_000_000.0f, second.currentLabelMax(), 1.0f, "重启优先读库内极值");
        assertTrue(second.isCalibrated(), "重启后不得重走冷启动");
        assertEquals(persistedCalibTime, second.lastCalibrationTimeMs());
        assertEquals(persistedHistoryStart, second.historyStartMs());

        // 距上次校正不足 7 天：直接使用库中 labelMax（refresh 不动标尺）
        stub.view = agg(168, 99_000_000, 99_000_000);
        clock[0] = persistedCalibTime + 6 * 24 * HOUR;
        assertEquals(CalibrationEngine.Action.ROLLING_NOT_DUE, second.refreshIfNeeded());
        assertEquals(6_000_000.0f, second.currentLabelMax(), 1.0f);

        // 已超 7 天：补做滚动校正（需求第 4 节第 3 条）
        stub.view = agg(168, 10_000_000, 4_000_000);
        clock[0] = persistedCalibTime + 168 * HOUR + 61_000L;
        assertEquals(CalibrationEngine.Action.ROLLING_APPLIED, second.refreshIfNeeded());
        assertEquals(12_000_000.0f, second.currentLabelMax(), 2.0f);

        // 冷启动期内重启：起点沿用库值，继续 3 天逻辑而非归零重来
        StubSource partial = new StubSource();
        long baseB = 1_765_000_000_000L;
        long[] clockB = {baseB + 50 * HOUR};
        partial.view = agg(50, 100_000, 80_000);
        CalibrationEngine boot1 = new CalibrationEngine(5_000_000L, partial, () -> clockB[0]);
        boot1.restoreFromStore();                         // 首启：history_start 落 50h 时刻
        clockB[0] = baseB + 51 * HOUR;
        boot1.refreshIfNeeded();                          // COLD: 150k 刷新并落库
        CalibrationEngine boot2 = new CalibrationEngine(1.0, partial, () -> clockB[0]);
        boot2.restoreFromStore();                         // "重启"：非法 fallback 被库中 150k 覆盖
        assertEquals(150_000.0f, boot2.currentLabelMax(), 1.0f, "冷启动刷新值必须跨重启保留");
        assertEquals(baseB + 50 * HOUR, boot2.historyStartMs(), "数据起点不得被重启重置");
        clockB[0] = baseB + 60 * HOUR;
        assertEquals(CalibrationEngine.Action.COLD_KEEP, boot2.refreshIfNeeded(),
                "同峰值幂等拍");
        assertFalse(boot2.isCalibrated(), "60h < 72h 仍是冷启动期");
    }

    /** 场景 5：异常兜底——null/NaN/写失败一律沿用安全极值，绝不出现 0/null/NaN。 */
    @Test
    void exceptionalSourcesNeverZeroOrNullLabelMax() {
        long[] clock = {0L};
        StubSource stub = new StubSource();
        CalibrationEngine calib = new CalibrationEngine(5_000_000L, stub, () -> clock[0]);
        calib.restoreFromStore();

        // 聚合不可用
        stub.view = null;
        clock[0] = HOUR;
        assertEquals(CalibrationEngine.Action.COLD_INSUFFICIENT_DATA, calib.refreshIfNeeded());
        assertEquals(5_000_000.0f, calib.currentLabelMax(), 0.5f);

        // NaN 峰值 → 钳到 10000 兜底（不是 NaN、不是 0）
        stub.view = agg(100, Double.NaN, Double.NaN);
        clock[0] += HOUR;
        assertEquals(CalibrationEngine.Action.COLD_REFRESHED, calib.refreshIfNeeded());
        assertEquals(CalibrationEngine.FLOOR_LABEL_MAX, calib.currentLabelMax(), 0.0f);

        // Infinity 峰值同样钳底
        stub.view = agg(100, Double.POSITIVE_INFINITY, 1.0);
        clock[0] += HOUR;
        calib.refreshIfNeeded();
        assertEquals(CalibrationEngine.FLOOR_LABEL_MAX, calib.currentLabelMax(), 0.0f);

        // 滚动期 NaN 均值：DEFERRED 沿用旧值（此处沿用上一步钳底 10000，先正常冻结）
        clock[0] = 72 * HOUR;
        assertEquals(CalibrationEngine.Action.FROZEN, calib.refreshIfNeeded());
        stub.view = agg(168, 1.0, Double.NaN);
        clock[0] = 72 * HOUR + 168 * HOUR + 1;
        assertEquals(CalibrationEngine.Action.ROLLING_DEFERRED, calib.refreshIfNeeded());
        assertEquals(CalibrationEngine.FLOOR_LABEL_MAX, calib.currentLabelMax(), 0.0f);

        // 元数据写炸：内存标尺照常原子更新（写库尽力而为，不反噬替换链路）
        stub.writesFail = true;
        stub.view = agg(168, 2_000_000, 1_000_000);
        clock[0] += 168 * HOUR + 1;
        assertEquals(CalibrationEngine.Action.ROLLING_APPLIED, calib.refreshIfNeeded());
        assertEquals(3_000_000.0f, calib.currentLabelMax(), 1.0f);
    }

    /** 推理联动：标尺同拍同尺 → 平峰预测值对 cap 变化尺度自洽；NaN 标尺回落静态值。 */
    @Test
    void engineConsumesScaleConsistently() throws IOException {
        long[] clock = {0L};
        StubSource stub = new StubSource();
        MlpModel model = MlpModelLoader.loadDefault();
        CalibrationEngine calib = new CalibrationEngine(model.labelMax(), stub, () -> clock[0]);
        calib.restoreFromStore();
        MlpInferenceEngine engine = new MlpInferenceEngine(model, calib::currentLabelMax);

        long openHour = 480_480L;
        TimeSeriesCollector collector = new TimeSeriesCollector(
                () -> 0L, () -> openHour * HOUR + 60_000L, 0L);
        for (long h = openHour - 168; h < openHour; h++) {
            collector.recordHour(h, 1_200_000L);
        }
        collector.tick(openHour * HOUR + 1_000L, 0L);
        collector.tick(openHour * HOUR + 2_000L, 0L);

        // 初始标尺 5M 下预测 ≈ 1.0M
        long predictedAt5M = engine.predictHourlyCount(openHour, collector);
        assertTrue(predictedAt5M > 800_000 && predictedAt5M < 1_200_000,
                "5M 标尺平峰量级异常: " + predictedAt5M);

        // 冷启动刷出新标尺 2.4M：预测仍良态且有界——denormalize 前先 clamp01，
        // 输出恒 ≤ 当前标尺（注意：只有计数位随 cap 缩放，sin/cos 位不变，
        // 新旧标尺预测值不必相等，但绝不允许 NaN/负值/越界）
        stub.view = agg(100, 1_600_000, 1_200_000);
        clock[0] = HOUR;
        assertEquals(CalibrationEngine.Action.COLD_REFRESHED, calib.refreshIfNeeded());
        assertEquals(2_400_000.0f, calib.currentLabelMax(), 1.0f);
        long predictedAt24M = engine.predictHourlyCount(openHour, collector);
        assertTrue(predictedAt24M > 0 && predictedAt24M <= 2_400_000L,
                "标尺 2.4M 下预测必须落于 (0, 2.4M] 有界区间: " + predictedAt24M);

        // 标尺 NaN：引擎回落当前模型静态 labelMax，绝不让 NaN 进反归一化
        MlpInferenceEngine guardEngine =
                new MlpInferenceEngine(model, () -> Double.NaN);
        assertEquals(model.labelMax(), guardEngine.currentLabelMax(), 0.5f);
        assertTrue(guardEngine.predictHourlyCount(openHour, collector) >= 0);
    }
}