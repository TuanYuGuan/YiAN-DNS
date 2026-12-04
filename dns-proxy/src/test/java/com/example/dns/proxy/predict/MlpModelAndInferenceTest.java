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
import java.time.LocalDateTime;
import java.time.ZoneId;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * MLP 装载、前向传播与反归一化量级测试（测试思路 3），
 * 以及 {@code AtomicReference} 权重热替换可见性测试。
 */
class MlpModelAndInferenceTest {

    private static long hourAt(int dayOffset, int hour) {
        LocalDateTime base = LocalDateTime.of(2026, 11, 16, 0, 0);
        long epochSec = base.plusDays(dayOffset).plusHours(hour)
                .atZone(ZoneId.systemDefault()).toEpochSecond();
        return Math.floorDiv(epochSec, 3_600L);
    }

    /** 满历史平峰 collector：每个小时恒为 hourly，openHour=base+7d。 */
    private static TimeSeriesCollector flatCollector(long hourly, long openHour) {
        TimeSeriesCollector collector = new TimeSeriesCollector(() -> 0L, () -> openHour * 3_600_000L + 60_000L, 0L);
        for (long h = openHour - 200; h < openHour; h++) {
            collector.recordHour(h, hourly);
        }
        return collector;
    }

    /** 默认模型资源可装载且维度为 7→16→1。 */
    @Test
    void defaultModelLoadsAndValidates() throws IOException {
        MlpModel model = MlpModelLoader.loadDefault();
        assertEquals(MlpModel.HIDDEN_SIZE, model.hiddenWeights().length);
        assertEquals(MlpModel.INPUT_SIZE, model.hiddenWeights()[0].length);
        assertEquals(MlpModel.HIDDEN_SIZE, model.outputWeights().length);
        assertEquals(0.0f, model.labelMin());
        assertEquals(5_000_000.0f, model.labelMax());
    }

    /**
     * 测试思路 3：反归一化量级。naive baseline 下 120 万平峰的满历史数据，
     * 预测值必须落在几十万~上千万区间且贴近输入量级（±60% 容差）。
     */
    @Test
    void denormalizedPredictionStaysInMillionScale() throws IOException {
        MlpModel model = MlpModelLoader.loadDefault();
        MlpInferenceEngine engine = new MlpInferenceEngine(model);
        long openHour = hourAt(10, 8);
        TimeSeriesCollector collector = flatCollector(1_200_000L, openHour);
        assertTrue(collector.weekHistoryAvailable(), "200 小时记录应满足周特征可用门槛");
        long predicted = engine.predictHourlyCount(openHour + 1, collector);
        assertTrue(predicted >= 100_000L && predicted <= 10_000_000L,
                "反归一化量级越界（期望几十万~上千万）: " + predicted);
        // naive baseline 期望：0.5·hist + 1/6·prev + 1/6·mean3 = 0.8336×1.2M ≈ 1.0M
        assertTrue(Math.abs(predicted - 1_200_000L) < 1_200_000L * 0.6D,
                "平峰输入下预测应贴近输入量级: " + predicted);
    }

    /** 冷启动（完全无历史）必须安全产出 0 量级预测而不是异常/负数/巨大值。 */
    @Test
    void coldStartPredictsZeroWithoutThrowing() throws IOException {
        MlpInferenceEngine engine = new MlpInferenceEngine(MlpModelLoader.loadDefault());
        long openHour = hourAt(0, 3);
        TimeSeriesCollector collector = new TimeSeriesCollector(
                () -> 0L, () -> openHour * 3_600_000L + 60_000L, 0L);
        long predicted = engine.predictHourlyCount(openHour + 1, collector);
        assertEquals(0L, predicted);
    }

    /**
     * AtomicReference 热替换：替换成"常数输出 1.0"的退化模型后，
     * 下一次推理立即读到 labelMax 反归一化值；旧引用不可变、新引用整体可见。
     */
    @Test
    void atomicModelSwapIsImmediatelyVisible() throws IOException {
        MlpModel base = MlpModelLoader.loadDefault();
        MlpInferenceEngine engine = new MlpInferenceEngine(base);
        long openHour = hourAt(10, 8);
        TimeSeriesCollector collector = flatCollector(1_200_000L, openHour);

        assertSame(base, engine.model());
        MlpModel constantModel = constantOutputModel();
        engine.replaceModel(constantModel);
        assertSame(constantModel, engine.model());

        long predicted = engine.predictHourlyCount(openHour + 1, collector);
        assertEquals(Math.round((double) constantModel.labelMax()), predicted,
                "热替换后推理必须整体使用新权重（b2=1 → 反归一化恒 labelMax）");
        assertNotSame(base, engine.model());
    }

    /** ThreadLocal 复用缓冲：同输入连续 200 次推理结果一致，验证缓冲无残留串扰。 */
    @Test
    void reusedScratchYieldsStableResults() throws IOException {
        MlpInferenceEngine engine = new MlpInferenceEngine(MlpModelLoader.loadDefault());
        long openHour = hourAt(3, 17);
        TimeSeriesCollector collector = flatCollector(900_000L, openHour);
        long first = engine.predictHourlyCount(openHour + 1, collector);
        for (int i = 0; i < 200; i++) {
            assertEquals(first, engine.predictHourlyCount(openHour + 1, collector),
                    "第 " + i + " 次推理与首次不一致（ThreadLocal 缓冲疑似脏读）");
        }
    }

    /** 隐藏权重全 0、outputBias=1 的退化模型（输出恒 1.0 → 反归一化恒 labelMax）。 */
    private static MlpModel constantOutputModel() {
        float[][] w1 = new float[MlpModel.HIDDEN_SIZE][MlpModel.INPUT_SIZE];
        float[] b1 = new float[MlpModel.HIDDEN_SIZE];
        float[] w2 = new float[MlpModel.HIDDEN_SIZE];
        float[] inMin = {0.0f, 0.0f, -1.0f, -1.0f, -1.0f, -1.0f, 0.0f};
        float[] inMax = {5_000_000.0f, 5_000_000.0f, 1.0f, 1.0f, 1.0f, 1.0f, 5_000_000.0f};
        return new MlpModel(w1, b1, w2, 1.0f, inMin, inMax, 0.0f, 5_000_000.0f);
    }
}