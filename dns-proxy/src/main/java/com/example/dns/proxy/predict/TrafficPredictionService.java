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

import java.util.function.LongSupplier;

/**
 * 流量趋势预测服务（任务 3）：每小时触发一次 MLP 推理，产出
 * {@code predictedHourlyCount / warning / confidence} 三元组快照，
 * 发布为 {@code volatile} 不可变 record 供 {@code GET /api/v1/metrics/predict} 读取，
 * 并经 {@link PredictionStore} 落库 SQLite {@code metrics_prediction} 表。
 *
 * <p><b>双触发、单目标去重</b>：</p>
 * <ul>
 *   <li>主路径：{@link TimeSeriesCollector} 跨整点封账回调（惰性计算口径）；</li>
 *   <li>兜底路径：本服务"traffic-predictor"后台虚拟线程 sleep 到下一整点+宽限后补跑——
 *   两条路径收敛到同一 targetHour，{@code lastPredictedTargetHour} 去重不重复推理；</li>
 *   <li>启动后立即跑一次（冷启动特征降级，先给 API 一个合法快照）。</li>
 * </ul>
 *
 * <p><b>warning 判定（需求原式）</b>：预测解析次数 &gt; 历史最大小时解析量×0.8
 * 或 ≥ 配置阈值（装配常量 {@value #DEFAULT_WARNING_HOURLY_COUNT}，与容量/闸门常量
 * 同口径"装配常量非 yaml 配置项"，构造可覆盖）。
 * 历史量为 0（冷启动）时倍数条款不触发，防止 0&gt;0 误报。</p>
 *
 * <p><b>confidence</b>：SQLite 中"已封口目标小时"的预测 vs 实际配对 MAPE 换算
 * {@code clamp(1-MAPE, 0.5, 0.99)}；配对样本不足（新部署）返回冷启动默认
 * {@value #DEFAULT_CONFIDENCE} 并标注。</p>
 */
public final class TrafficPredictionService implements PredictionSource {

    /** warning 小时解析量阈值（装配常量，400 万/小时）。 */
    public static final long DEFAULT_WARNING_HOURLY_COUNT = 4_000_000L;
    /** 冷启动默认置信度（SQLite 配对样本不足时使用）。 */
    public static final double DEFAULT_CONFIDENCE = 0.85D;
    /** 置信度估计所需最少配对样本。 */
    public static final int MIN_CONFIDENCE_SAMPLES = 6;
    /** 整点对齐宽限：越过整点后延迟该毫秒再兜底推理，等待采集器差分完成。 */
    static final long HOUR_ALIGN_GRACE_MS = 5_000L;

    /**
     * 对管理 API 发布的不可变预测快照（volatile 单次赋值发布，读侧无锁）。
     *
     * @param predictedHourlyCount 下一小时总解析次数预测（反归一化真实量纲）
     * @param warning              是否触发预警
     * @param confidence           置信度（0~1 两位小数）
     * @param targetHourEpoch      预测目标 epoch 小时桶
     * @param predictedAtMs        本次推理时间（epoch 毫秒）
     * @param historyMaxHourlyCount 判定所用的历史最大小时解析量（诊断）
     */
    public record PredictionSnapshot(long predictedHourlyCount, boolean warning, double confidence,
                                     long targetHourEpoch, long predictedAtMs,
                                     long historyMaxHourlyCount) {
    }

    private final TimeSeriesCollector collector;
    private final MlpInferenceEngine engine;
    private final PredictionStore store;
    private final long warningHourlyCountThreshold;
    private final LongSupplier epochMillis;

    private volatile PredictionSnapshot latest;
    private volatile long lastPredictedTargetHour = Long.MIN_VALUE;
    private volatile boolean running;
    private Thread loop;

    public TrafficPredictionService(TimeSeriesCollector collector, MlpInferenceEngine engine,
                                    PredictionStore store) {
        this(collector, engine, store, DEFAULT_WARNING_HOURLY_COUNT, System::currentTimeMillis);
    }

    /**
     * 完整构造（测试注入阈值与时钟）。
     *
     * @param collector               小时时序（特征数据源）
     * @param engine                  推理引擎（AtomicReference 读当前模型）
     * @param store                   持久化端口；null 按 {@link PredictionStore#NOOP} 处理
     * @param warningHourlyCountThreshold warning 绝对阈值
     * @param epochMillis             墙钟源
     */
    public TrafficPredictionService(TimeSeriesCollector collector, MlpInferenceEngine engine,
                                    PredictionStore store, long warningHourlyCountThreshold,
                                    LongSupplier epochMillis) {
        if (collector == null || engine == null) {
            throw new IllegalArgumentException("collector and engine are required");
        }
        this.collector = collector;
        this.engine = engine;
        this.store = store == null ? PredictionStore.NOOP : store;
        this.warningHourlyCountThreshold = Math.max(1L, warningHourlyCountThreshold);
        this.epochMillis = epochMillis == null ? System::currentTimeMillis : epochMillis;
        // 封账主路径：整点封口即推理下一小时（与兜底循环在 predictAndPublish 去重）
        this.collector.setHourSealedListener(new TimeSeriesCollector.HourSealedListener() {
            @Override
            public void onHourSealed(long sealedHour, long sealedCount, long openHour, long openTotal) {
                predictAndPublish(openHour + 1L);
            }
        });
    }

    /** 启动兜底循环（幂等）：先跑冷启动首预测，再每小时对齐唤醒。 */
    public synchronized void start() {
        if (running) {
            return;
        }
        running = true;
        loop = Thread.ofVirtual().name("traffic-predictor").start(this::runLoop);
    }

    /** 停止兜底循环（幂等，join 超时不阻塞关闭序列）。 */
    public synchronized void close() {
        this.running = false;
        Thread thread = loop;
        loop = null;
        if (thread != null) {
            thread.interrupt();
            try {
                thread.join(3_000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** 最近一次预测快照；未产生时为 null（API 侧映射 503）。 */
    public PredictionSnapshot latest() {
        return latest;
    }

    /**
     * {@link PredictionSource} 端口：把内存快照折算成 REST 视图（volatile 单次读，无锁）。
     *
     * @return 预测视图；引擎尚未产出时为 null（控制器映射 503）
     */
    @Override
    public PredictionSource.PredictionView latestPrediction() {
        PredictionSnapshot snapshot = latest;
        if (snapshot == null) {
            return null;
        }
        return new PredictionSource.PredictionView(
                snapshot.predictedHourlyCount(), snapshot.warning(), snapshot.confidence());
    }

    /**
     * 对指定目标小时执行一次推理并发布快照；同一目标小时去重
     * （封账主路径与整点兜底路径只会实际推理一次）。
     *
     * @param targetHour 目标 epoch 小时桶
     * @return 本次或此前已发布的快照；去重跳过时返回既有快照
     */
    public PredictionSnapshot predictAndPublish(long targetHour) {
        if (targetHour == lastPredictedTargetHour && latest != null) {
            return latest;
        }
        long predicted = engine.predictHourlyCount(targetHour, collector);
        long historyMax = collector.maxSealedCount();
        boolean warning = (historyMax > 0L && predicted > (long) (historyMax * 0.8D))
                || predicted >= warningHourlyCountThreshold;
        double confidence = currentConfidence();
        long nowMs = epochMillis.getAsLong();
        PredictionSnapshot snapshot = new PredictionSnapshot(predicted, warning, confidence,
                targetHour, nowMs, historyMax);
        lastPredictedTargetHour = targetHour;
        latest = snapshot;
        try {
            store.savePrediction(nowMs, targetHour, predicted, warning, confidence);
        } catch (RuntimeException e) {
            // 落库失败只降级画图数据，预测快照照常发布
            System.err.println("[WARN] 预测结果落库失败（内存快照仍有效）: " + e.getMessage());
        }
        return snapshot;
    }

    /** 预测"下一个开放小时"（API 冷路径与兜底循环共用）。 */
    public PredictionSnapshot predictNextHour() {
        return predictAndPublish(collector.currentOpenHour() + 1L);
    }

    private double currentConfidence() {
        Double stored;
        try {
            stored = store.recentConfidence();
        } catch (RuntimeException e) {
            stored = null;
        }
        return stored == null ? DEFAULT_CONFIDENCE : stored;
    }

    private void runLoop() {
        try {
            // 冷启动首预测：特征多为降级 0，仍产出合法快照供 API/看板使用
            predictNextHour();
        } catch (RuntimeException e) {
            System.err.println("[WARN] 冷启动首预测失败（等待整点触发）: " + e.getMessage());
        }
        while (running) {
            try {
                Thread.sleep(millisUntilNextHour());
                predictNextHour();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (RuntimeException e) {
                System.err.println("[WARN] 定时预测一轮失败（下小时继续）: " + e.getMessage());
            }
        }
    }

    /** sleep 时长：下一个墙钟整点 + 宽限 - 当前（下限 1 秒防忙轮询）。 */
    private long millisUntilNextHour() {
        long now = epochMillis.getAsLong();
        long boundary = (now / TimeSeriesCollector.HOUR_MILLIS + 1L) * TimeSeriesCollector.HOUR_MILLIS;
        long waitMs = boundary + HOUR_ALIGN_GRACE_MS - now;
        return Math.max(waitMs, 1_000L);
    }
}