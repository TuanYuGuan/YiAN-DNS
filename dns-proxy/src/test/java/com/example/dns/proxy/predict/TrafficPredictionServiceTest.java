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

import com.example.dns.web.PredictionSource;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 预测服务测试（任务 3）：warning 双判据（历史 0.8 倍 / 配置阈值）、置信度兜底、
 * 同目标去重、落库失败降级、REST 视图折算、整点封账联动。
 */
class TrafficPredictionServiceTest {

    private static final long HOUR = 3_600_000L;

    /** 预测落库调用记录桩。 */
    private static class RecordingStore implements PredictionStore {
        final List<long[]> predictions = new ArrayList<>();
        final List<Double> confidences = new ArrayList<>();
        Double confidence = 0.72;

        @Override
        public void saveHourTraffic(long sealedHour, long sealedCount) {
            // 采集器路径，本测试不关心
        }

        @Override
        public void savePrediction(long predictedAtMs, long targetHour, long predictedCount,
                                   boolean warning, double confidence) {
            predictions.add(new long[]{targetHour, predictedCount, warning ? 1 : 0});
            confidences.add(confidence);
        }

        @Override
        public Double recentConfidence() {
            return confidence;
        }
    }

    /** 落库必炸桩：验证存储异常不反噬快照发布。 */
    private static final class ThrowingStore extends RecordingStore {
        @Override
        public void savePrediction(long predictedAtMs, long targetHour, long predictedCount,
                                   boolean warning, double confidence) {
            super.savePrediction(predictedAtMs, targetHour, predictedCount, warning, confidence);
            throw new IllegalStateException("模拟磁盘满");
        }
    }

    /** 满环平峰 + 两拍 tick 把采集器推进到 openHour 开放态（service 依赖 currentOpenHour）。 */
    private static TimeSeriesCollector flatCollector(long openHour, long hourly) {
        TimeSeriesCollector collector = new TimeSeriesCollector(
                () -> 0L, () -> openHour * HOUR + 60_000L, 0L);
        for (long h = openHour - 168; h < openHour; h++) {
            collector.recordHour(h, hourly);
        }
        collector.tick(openHour * HOUR + 1_000L, 0L);   // 建树拍
        collector.tick(openHour * HOUR + 2_000L, 0L);   // 开放小时定位拍
        return collector;
    }

    /** 判据 1：无历史峰值干扰的平峰满环，预测贴近 0.834×平峰且触发 ">0.8×historyMax"。 */
    @Test
    void warningByRelativeHistoryMax() throws IOException {
        long openHour = 500_000L;
        TimeSeriesCollector collector = flatCollector(openHour, 1_200_000L);
        TrafficPredictionService service = new TrafficPredictionService(
                collector, new MlpInferenceEngine(MlpModelLoader.loadDefault()),
                new RecordingStore(), TrafficPredictionService.DEFAULT_WARNING_HOURLY_COUNT,
                () -> 1_700_000_000_000L);
        // 预测目标取"刚封口位"（openHour）：prev1=ring 1.2M，语义等价于整点联动后的下一拍
        TrafficPredictionService.PredictionSnapshot snapshot = service.predictAndPublish(openHour);
        assertNotNull(snapshot);
        // naive baseline 期望 ≈ 0.8336×1.2M ≈ 1.0M
        assertTrue(snapshot.predictedHourlyCount() > 800_000L
                        && snapshot.predictedHourlyCount() < 1_200_000L,
                "平峰预测量级异常: " + snapshot.predictedHourlyCount());
        assertTrue(snapshot.warning(),
                "预测必须高于历史最大(1.2M)×0.8=960k 之一才通过——当前贴近量级应触发相对预警");
        assertEquals(0.72, snapshot.confidence(), 0.0001, "store 置信度优先");
    }

    /** 判据 2：历史存在显著尖峰（0.8×max 抬升）时相对条款不触发 → warning=false。 */
    @Test
    void noWarningWhenHistoryPeakDominates() throws IOException {
        long openHour = 500_500L;
        TimeSeriesCollector collector = flatCollector(openHour, 1_200_000L);
        // 抬升某历史小时：0.8×2.0M=1.6M 高于本预测 → 相对条款静默
        collector.recordHour(openHour - 25, 2_000_000L);
        TrafficPredictionService service = new TrafficPredictionService(
                collector, new MlpInferenceEngine(MlpModelLoader.loadDefault()),
                PredictionStore.NOOP);
        TrafficPredictionService.PredictionSnapshot snapshot = service.predictAndPublish(openHour);
        assertFalse(snapshot.warning(),
                "预测 " + snapshot.predictedHourlyCount() + " 不应越过 0.8×2M 且低于默认 4M 阈值");
        assertEquals(TrafficPredictionService.DEFAULT_CONFIDENCE, snapshot.confidence(), 0.0001,
                "NOOP store 按冷启动默认置信度");
    }

    /** 判据 3：低于历史比值但越过配置绝对阈值仍须 warning（阈值构造注入）。 */
    @Test
    void absoluteThresholdOverridesRelative() throws IOException {
        long openHour = 500_900L;
        TimeSeriesCollector collector = flatCollector(openHour, 1_200_000L);
        // 抬高历史峰值压住相对条款（同判据 2 手法）
        collector.recordHour(openHour - 25, 2_000_000L);
        TrafficPredictionService service = new TrafficPredictionService(
                collector, new MlpInferenceEngine(MlpModelLoader.loadDefault()),
                PredictionStore.NOOP, 900_000L, () -> System.currentTimeMillis());
        TrafficPredictionService.PredictionSnapshot snapshot = service.predictAndPublish(openHour);
        assertTrue(snapshot.warning(), "预测应越过注入阈值 900k: " + snapshot.predictedHourlyCount());
    }

    /** 同一目标小时去重：重复调用只推理/落库一次，快照引用稳定。 */
    @Test
    void duplicateTargetDeduplicated() throws IOException {
        long openHour = 501_000L;
        RecordingStore store = new RecordingStore();
        TrafficPredictionService service = new TrafficPredictionService(
                flatCollector(openHour, 800_000L),
                new MlpInferenceEngine(MlpModelLoader.loadDefault()), store, 4_000_000L,
                () -> 2_000_000_000_000L);
        TrafficPredictionService.PredictionSnapshot first = service.predictAndPublish(openHour);
        TrafficPredictionService.PredictionSnapshot second = service.predictAndPublish(openHour);
        assertSame(first, second, "同目标重复调用必须返回既有快照");
        assertEquals(1, store.predictions.size(), "同目标只落库一次");
    }

    /** 落库异常降级：快照照常发布（预测可用性优先于持久化）。 */
    @Test
    void storeFailureStillPublishesSnapshot() throws IOException {
        long openHour = 501_100L;
        TrafficPredictionService service = new TrafficPredictionService(
                flatCollector(openHour, 700_000L),
                new MlpInferenceEngine(MlpModelLoader.loadDefault()), new ThrowingStore());
        TrafficPredictionService.PredictionSnapshot snapshot = service.predictAndPublish(openHour);
        assertNotNull(service.latest());
        assertEquals(snapshot.predictedHourlyCount(), service.latest().predictedHourlyCount());
    }

    /** REST 端口折算：快照未产出 null；产出后与三字段一致。 */
    @Test
    void predictionSourceViewMapping() throws IOException {
        long openHour = 501_200L;
        TrafficPredictionService service = new TrafficPredictionService(
                flatCollector(openHour, 1_000_000L),
                new MlpInferenceEngine(MlpModelLoader.loadDefault()), PredictionStore.NOOP);
        assertNull(service.latestPrediction(), "未推理前视图必须 null（控制器 503 语义）");
        TrafficPredictionService.PredictionSnapshot snapshot = service.predictAndPublish(openHour);
        PredictionSource.PredictionView view = service.latestPrediction();
        assertNotNull(view);
        assertEquals(snapshot.predictedHourlyCount(), view.predictedHourlyCount());
        assertEquals(snapshot.warning(), view.warning());
        assertEquals(snapshot.confidence(), view.confidence(), 0.0001);
    }

    /** 封账联动：采集器整点封口即驱动"下一小时"预测（不依赖兜底循环）。 */
    @Test
    void sealedEventTriggersNextHourPrediction() throws IOException {
        long startHour = 501_300L;
        TimeSeriesCollector collector = new TimeSeriesCollector(
                () -> 0L, () -> (startHour + 1) * HOUR, 0L);
        long target = startHour + 1;
        for (long h = target - 168; h < target; h++) {
            collector.recordHour(h, 1_500_000L);
        }
        RecordingStore store = new RecordingStore();
        TrafficPredictionService service = new TrafficPredictionService(
                collector, new MlpInferenceEngine(MlpModelLoader.loadDefault()), store);
        // 建树 + 一拍累计 + 跨整点
        collector.tick(startHour * HOUR + 1_000L, 0L);
        collector.tick(startHour * HOUR + 2_000L, 50L);
        collector.tick((startHour + 1) * HOUR + 1_000L, 100L);
        assertEquals(1, store.predictions.size(), "封账必须恰联动一次预测落库");
        assertEquals(startHour + 2, store.predictions.get(0)[0],
                "预测目标=新开放小时的下一小时");
        assertNotNull(service.latest());
    }
}