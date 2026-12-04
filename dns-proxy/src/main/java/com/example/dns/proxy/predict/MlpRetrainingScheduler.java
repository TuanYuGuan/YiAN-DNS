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


import java.util.Map;
import java.util.function.DoubleSupplier;
import java.util.function.LongSupplier;

/**
 * 低谷期 MLP 在线重训练调度器（核心难点 2 的实现）。
 *
 * <p><b>后台守护虚拟线程</b>：{@code Thread.ofVirtual().name("mlp-retraining")}，
 * 每秒一个节奏 tick，停启协议与 {@code SqlitePersistenceService.statsLoopBody} 同款
 * （volatile running + interrupt + join 超时）。</p>
 *
 * <p><b>低谷判定（迟滞状态机，防抖）</b>：</p>
 * <ul>
 *   <li>{@code lowLoadWindow} 标记：初始假；</li>
 *   <li>进入：最近 5 分钟平均 QPS &lt; 容量×{@value #LOW_LOAD_RATIO}
 *       <b>且持续 ≥ {@value #LOW_LOAD_SUSTAIN_MS} 毫秒</b>才置真；</li>
 *   <li>退出：QPS &gt; 容量×{@value #HIGH_LOAD_RATIO} 立即清标记并复位持续计时
 *       ——高峰禁止学习，定时动作触发也不执行；</li>
 *   <li>中间带（10%~30%）：已处低谷则维持（迟滞），未进低谷则复位计时
 *       （"持续 5 分钟"语义要求低于 10% 的窗口不被中途抬高打断）。</li>
 * </ul>
 *
 * <p><b>容量口径</b>：{@value #CAPACITY_QPS} QPS 装配常量，与按查询准入闸门
 * {@code DnsGatewayApplication.PREDICTIVE_MAX_VIRTUAL_THREADS}（5000）同源对齐；
 * 单例查询链路中并发在途虚拟线程数即吞吐水位代理。</p>
 *
 * <p><b>学习动作</b>：低谷期读 SQLite 最近 14 天小时流量（需求基线 7 天，
 * 再往前各取 7 天做"同时段均值"特征回看，保证样本特征完整），构建与线上推理
 * <b>同一套</b>特征提取管线产出的样本（含 23:59→00:00 跨日连续性），全批 SGD 修正权重，
 * 完成后经 {@code AtomicReference}（封装在 {@link MlpInferenceEngine#replaceModel}）
 * <b>原子热替换</b>——推理线程无锁、零等待，绝不可能读到半旧半新的权重。</p>
 *
 * <p><b>训练中断保护</b>：SGD 每一轮开始前复查 QPS，若流量已抬回高峰立即放弃本轮成果
 * （不替换引用），把 CPU/磁盘让回给解析主链路。</p>
 */
public final class MlpRetrainingScheduler {

    /** 系统容量基准 QPS（装配常量，对齐 PREDICTIVE_MAX_VIRTUAL_THREADS，非配置项）。 */
    public static final double CAPACITY_QPS = 5_000.0D;
    /** 低谷阈值：容量比例 10%。 */
    public static final double LOW_LOAD_RATIO = 0.10D;
    /** 高峰禁令阈值：容量比例 30%。 */
    public static final double HIGH_LOAD_RATIO = 0.30D;
    /** 低谷持续时长门槛（毫秒，需求"持续时间 > 5 分钟"）。 */
    public static final long LOW_LOAD_SUSTAIN_MS = 5 * 60_000L;
    /** QPS 评估窗口（秒）：需求"过去 5 分钟平均 QPS"。 */
    public static final int QPS_WINDOW_SECONDS = 300;
    /** 两次重训练最小间隔（毫秒）：小时级数据每小时才有新信息，取 6 小时兼顾 I/O 预算。 */
    public static final long TRAIN_MIN_INTERVAL_MS = 6 * 3_600_000L;
    /** 构建训练集回看的小时数：7 天样本 + 7 天特征回看窗口。 */
    public static final int TRAIN_LOOKBACK_HOURS = 14 * 24;
    /** 触发训练的最小有效样本数（不足则等待更多历史）。 */
    public static final int MIN_TRAIN_SAMPLES = 48;

    /** tick 节奏（毫秒）。 */
    static final long TICK_MS = 1_000L;

    /** 一次训练尝试的结果（公开便于单测断言与诊断展示）。 */
    public enum Outcome {
        /** 训练完成并已原子替换线上模型。 */
        TRAINED,
        /** 高峰（QPS>30% 容量）：强制跳过。 */
        SKIPPED_HIGH_LOAD,
        /** 低谷计时未满 5 分钟或迟滞窗口尚未打开。 */
        SKIPPED_NOT_LOW_YET,
        /** 距上次训练未满最小间隔。 */
        SKIPPED_INTERVAL,
        /** SQLite 不可用：在线学习关闭（推理不受影响）。 */
        SKIPPED_NO_STORAGE,
        /** 训练样本不足，等待更多历史。 */
        SKIPPED_INSUFFICIENT_DATA,
        /** 训练被 QPS 抬升中断：保留旧权重。 */
        SKIPPED_TRAIN_ABORTED,
        /** 训练异常。 */
        FAILED
    }

    private final TimeSeriesCollector collector;
    private final MlpInferenceEngine engine;
    private final DoubleSupplier capacityQps;
    private final LongSupplier epochMillis;
    private final TrainingDataLoader dataLoader;

    private final java.util.concurrent.atomic.AtomicBoolean running =
            new java.util.concurrent.atomic.AtomicBoolean(false);
    private volatile Thread worker;

    /** 低谷窗口标记（需求点名的状态位）。 */
    private volatile boolean lowLoadWindow;
    private volatile long lowLoadSinceMs;
    private volatile long lastTrainAtMs;
    private volatile Outcome lastOutcome;
    private volatile MlpOnlineTrainer.TrainResult lastTrainResult;
    private volatile int highLoadSkipCount;

    /** 训练数据加载端口：实现方从 SQLite（或测试桩）取最近窗口小时流量。 */
    public interface TrainingDataLoader {
        /**
         * 读取 {@code sinceHourBucket}（含）之后的小时流量。
         *
         * @return 小时桶 → 解析次数；存储不可用返回 null（调度器降级 SKIPPED_NO_STORAGE）
         */
        Map<Long, Long> loadHourTrafficSince(long sinceHourBucket);
    }

    public MlpRetrainingScheduler(TimeSeriesCollector collector, MlpInferenceEngine engine,
                                  TrainingDataLoader dataLoader) {
        this(collector, engine, dataLoader, () -> CAPACITY_QPS, System::currentTimeMillis);
    }

    /**
     * 完整构造（测试注入可控时钟与容量）。
     *
     * @param collector   小时时序收集器（QPS 与降级门槛数据源）
     * @param engine      推理引擎（AtomicReference 热替换目标）
     * @param dataLoader  训练数据加载端口；null 时在线学习关闭
     * @param capacityQps 系统容量 QPS 源
     * @param epochMillis 墙钟毫秒源
     */
    public MlpRetrainingScheduler(TimeSeriesCollector collector, MlpInferenceEngine engine,
                                  TrainingDataLoader dataLoader,
                                  DoubleSupplier capacityQps, LongSupplier epochMillis) {
        if (collector == null || engine == null) {
            throw new IllegalArgumentException("collector and engine are required");
        }
        this.collector = collector;
        this.engine = engine;
        this.dataLoader = dataLoader;
        this.capacityQps = capacityQps == null ? () -> CAPACITY_QPS : capacityQps;
        this.epochMillis = epochMillis == null ? System::currentTimeMillis : epochMillis;
    }

    /** 启动后台守护虚拟线程（幂等）。 */
    public void start() {
        if (running.compareAndSet(false, true)) {
            worker = Thread.ofVirtual().name("mlp-retraining").start(this::runLoop);
            System.out.println("[INFO] MLP 低谷期重训练调度已启动（低谷<"
                    + (int) (LOW_LOAD_RATIO * 100) + "%容量、持续>"
                    + (LOW_LOAD_SUSTAIN_MS / 60_000L) + "分钟、高峰>"
                    + (int) (HIGH_LOAD_RATIO * 100) + "%强制跳过）");
        }
    }

    /** 停止调度线程（幂等）。 */
    public void close() {
        if (running.compareAndSet(true, false)) {
            Thread thread = worker;
            worker = null;
            if (thread != null) {
                thread.interrupt();
                try {
                    thread.join(3_000L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    /** 当前是否处于低谷窗口。 */
    public boolean isLowLoadWindow() {
        return lowLoadWindow;
    }

    /** 高峰跳过次数（诊断）。 */
    public int getHighLoadSkipCount() {
        return highLoadSkipCount;
    }

    /** 最近一次训练结果（诊断；可能为 null=从未成功训练）。 */
    public MlpOnlineTrainer.TrainResult getLastTrainResult() {
        return lastTrainResult;
    }

    /** 最近一次尝试结果（诊断）。 */
    public Outcome getLastOutcome() {
        return lastOutcome;
    }

    private void runLoop() {
        while (running.get()) {
            try {
                Thread.sleep(TICK_MS);
                tick();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (RuntimeException | Error e) {
                // 调度器绝不因单轮异常退出：记录后继续下一拍
                System.err.println("[WARN] MLP 重训练 tick 异常: " + e);
            }
        }
    }

    /** 单拍状态机（package 可见供测试直接驱动，不依赖真实 sleep）。 */
    void tick() {
        updateLowLoadWindow();
        long now = epochMillis.getAsLong();
        if (lowLoadWindow && now - lastTrainAtMs >= TRAIN_MIN_INTERVAL_MS) {
            retryTraining();
        }
    }

    /** 低谷计时 + 迟滞状态机。 */
    void updateLowLoadWindow() {
        long now = epochMillis.getAsLong();
        double qps = collector.averageQps(QPS_WINDOW_SECONDS);
        double capacity = Math.max(capacityQps.getAsDouble(), 1.0D);
        if (qps < capacity * LOW_LOAD_RATIO) {
            if (lowLoadSinceMs == 0L) {
                lowLoadSinceMs = now;
            }
            if (!lowLoadWindow && now - lowLoadSinceMs >= LOW_LOAD_SUSTAIN_MS) {
                lowLoadWindow = true;
                System.out.println("[INFO] 进入低负载窗口：QPS=" + (int) qps
                        + " < " + (int) (capacity * LOW_LOAD_RATIO) + " 持续超 5 分钟，允许在线学习");
            }
        } else if (qps > capacity * HIGH_LOAD_RATIO) {
            if (lowLoadWindow) {
                System.out.println("[WARN] 流量抬升至高峰（QPS=" + (int) qps + "），退出低负载窗口，禁止在线学习");
                highLoadSkipCount++;
            }
            lowLoadWindow = false;
            lowLoadSinceMs = 0L;
        } else if (!lowLoadWindow) {
            // 中间带且尚未进低谷：5 分钟"持续低于 10%"被打断，复位计时
            lowLoadSinceMs = 0L;
        }
        // 中间带且已在低谷：保持（迟滞，退出线=30%）
    }

    /**
     * 执行一次"训练→原子替换"尝试（tick 自动触发与测试/手动触发共用）。
     * 间隔纪律只在自动路径（{@link #tick()}）把关，本方法忠实执行当前判定。
     *
     * @return 本次尝试结果；除 TRAINED 外线上模型保证原样不动
     */
    public Outcome attemptTraining() {
        try {
            Outcome outcome = trainNowInternal();
            lastOutcome = outcome;
            return outcome;
        } catch (RuntimeException e) {
            lastOutcome = Outcome.FAILED;
            System.err.println("[WARN] MLP 在线重训练失败（保留旧权重）: " + e);
            return Outcome.FAILED;
        }
    }

    private void retryTraining() {
        attemptTraining();
    }

    private Outcome trainNowInternal() {
        long now = epochMillis.getAsLong();
        double qps = collector.averageQps(QPS_WINDOW_SECONDS);
        double capacity = Math.max(capacityQps.getAsDouble(), 1.0D);
        if (qps > capacity * HIGH_LOAD_RATIO) {
            highLoadSkipCount++;
            // 高峰强制挂起：清标记，即便定时任务触发也不允许学习
            lowLoadWindow = false;
            lowLoadSinceMs = 0L;
            return Outcome.SKIPPED_HIGH_LOAD;
        }
        if (!lowLoadWindow) {
            highLoadSkipCount++;
            return Outcome.SKIPPED_NOT_LOW_YET;
        }
        if (dataLoader == null) {
            return Outcome.SKIPPED_NO_STORAGE;
        }

        long wallHour = now / TimeSeriesCollector.HOUR_MILLIS;
        Map<Long, Long> history = dataLoader.loadHourTrafficSince(wallHour - TRAIN_LOOKBACK_HOURS);
        if (history == null) {
            return Outcome.SKIPPED_NO_STORAGE;
        }

        // 与线上推理同一特征管线构建样本（降级规则逐位一致），标签=该小时真实解析量；
        // 标尺取本拍快照——SGD 损失（归一化空间）与线上反归一化同尺的关键即训练/推理同拍同值
        final double labelMax = engine.currentLabelMax();
        TrainingDataBuilder.Dataset dataset = TrainingDataBuilder.build(
                engine.model(), history, wallHour, MIN_TRAIN_SAMPLES, labelMax);
        if (dataset == null) {
            return Outcome.SKIPPED_INSUFFICIENT_DATA;
        }

        MlpOnlineTrainer.TrainResult result = MlpOnlineTrainer.train(
                engine.model(), dataset.xs(), dataset.ys(), () ->
                        collector.averageQps(QPS_WINDOW_SECONDS) > capacity * HIGH_LOAD_RATIO);
        if (result == null) {
            // 训练轮间复查到高峰才中断（!running 不作为 abort 条件：
            // close 并发窗口内一轮毫秒级训练自然跑完，join 超时兜底，不构成停顿风险）
            highLoadSkipCount++;
            System.out.println("[WARN] MLP 在线训练中途遭遇高峰，本轮放弃替换");
            return Outcome.SKIPPED_TRAIN_ABORTED;
        }
        // 原子热替换：模型引用一次性更新，推理侧下一次前向即生效，全程无锁
        engine.replaceModel(result.model());
        lastTrainResult = result;
        lastTrainAtMs = now;
        System.out.println("[INFO] MLP 在线重训练完成并原子热替换：samples=" + result.samples()
                + ", epochs=" + result.epochs() + ", mse=" + String.format("%.6f", result.mse()));
        return Outcome.TRAINED;
    }
}