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

import java.util.ArrayDeque;

/**
 * 预测性容量计算引擎（纯计算，无 I/O、无锁）。
 *
 * <p>本类严格实现以下五条数学契约，采样间隔固定为 {@code Δt = 1s}：</p>
 *
 * <ol>
 *   <li><b>数据平滑（EMA）</b>：
 *       {@code EMA(t) = 0.3 * C(t) + 0.7 * EMA(t-1)}</li>
 *   <li><b>离散导数</b>：
 *       {@code v(t) = EMA(t) - EMA(t-1)}；
 *       {@code a(t) = EMA(t) - 2*EMA(t-1) + EMA(t-2)}；
 *       {@code jerk(t) = a(t) - a(t-1)}</li>
 *   <li><b>泰勒预测（5 秒后）</b>：
 *       {@code predict(t+5) = EMA(t) + v(t)*5 + 0.5*a(t)*25}</li>
 *   <li><b>动态阶数裁剪（皮亚诺余项约束）</b>：最近 {@code N=5} 个采样点标准差
 *       {@code σ > 3.0} 时判定噪声主导，强制降阶为
 *       {@code predict(t+5) = EMA(t) + v(t)*5}</li>
 *   <li><b>拉格朗日安全边际</b>：
 *       {@code M = max(|jerk(t)|)}，{@code M = Math.min(M, MAX_JERK_LIMIT)}，
 *       {@code R_bound = (M / 6.0) * 125}，
 *       {@code safetyThreshold = Math.max(MAX_VIRTUAL_THREADS - R_bound, MIN_SAFETY_THRESHOLD)}</li>
 * </ol>
 *
 * <p><b>线程模型：</b>状态更新是单写者契约，只能由同一个采样线程调用
 * {@link #update(double, long)}；最新快照通过 {@code volatile} 字段发布，
 * 任意线程可无锁调用 {@link #latest()} 读取。预测计算路径内禁止使用
 * {@code synchronized}，避免高 QPS 下出现锁竞争。</p>
 *
 * <p><b>工程层说明：</b>由预测值换算 {@code targetPermits}、向下取整安全红线属于
 * 工程加固，不改变上述五条公式的语义。</p>
 */
public final class PredictiveCapacityCalculator {

    /** EMA 平滑系数 α，公式契约值 0.3。 */
    public static final double EMA_ALPHA = 0.3;

    /** 标准差滑动窗口长度 N，公式契约值 5。 */
    public static final int NOISE_WINDOW = 5;

    /** 噪声判定阈值，公式契约值 3.0。 */
    public static final double NOISE_THRESHOLD = 3.0;

    /** 泰勒预测步长，单位秒，公式契约值 5。 */
    public static final int FORECAST_HORIZON_SECONDS = 5;

    /** 三阶导绝对值上限的默认值，可由构造器覆盖。 */
    public static final double DEFAULT_MAX_JERK_LIMIT = 64.0;

    /** 预测时长的三次方：5^3 = 125，用于拉格朗日余项。 */
    private static final double HORIZON_CUBED = 125.0;

    /** 二阶展开的阶乘：3! = 6。 */
    private static final double THIRD_ORDER_FACTORIAL = 6.0;

    /** 预测时长的平方：5^2 = 25。 */
    private static final double HORIZON_SQUARED = 25.0;

    private final int maxVirtualThreads;
    private final int minSafetyThreshold;
    private final int minPermits;
    private final double maxJerkLimit;

    /** 最近 N 个原始负载采样 C(t)。 */
    private final ArrayDeque<Double> loadWindow = new ArrayDeque<>(NOISE_WINDOW);

    /** 最近 N 个 jerk 采样，用于滑动窗口内的 M = max(|jerk|)。 */
    private final ArrayDeque<Double> jerkWindow = new ArrayDeque<>(NOISE_WINDOW);

    /** 是否已经收到第一个真实采样。 */
    private boolean initialized;

    /** 更新前为 EMA(t-1)，更新后为 EMA(t)。 */
    private double ema;

    /** 更新前为 EMA(t-2)，更新后为 EMA(t-1)。 */
    private double emaMinusOne;

    /** 上一个采样周期的二阶导 a(t-1)，用于计算 jerk(t)。 */
    private double previousAcceleration;

    /** 采样序号。 */
    private long sequence;

    /** 最新预测快照，volatile 发布，读路径无锁。 */
    private volatile CapacityForecast latest;

    /**
     * 使用默认最小许可数 1 构建计算器。
     *
     * @param maxVirtualThreads  公式中的 MAX_VIRTUAL_THREADS
     * @param minSafetyThreshold 公式中的 MIN_SAFETY_THRESHOLD
     * @param maxJerkLimit       公式中的 MAX_JERK_LIMIT
     */
    public PredictiveCapacityCalculator(int maxVirtualThreads, int minSafetyThreshold, double maxJerkLimit) {
        this(maxVirtualThreads, minSafetyThreshold, maxJerkLimit, 1);
    }

    /**
     * 构建计算器。
     *
     * @param maxVirtualThreads  公式中的 MAX_VIRTUAL_THREADS，必须大于 0
     * @param minSafetyThreshold 公式中的 MIN_SAFETY_THRESHOLD，必须大于等于 minPermits 且不超过最大值
     * @param maxJerkLimit       三阶导绝对值防御上限，必须为正的有限数
     * @param minPermits         预测目标允许的最小许可数，必须大于 0 且不超过最小安全阈值
     */
    public PredictiveCapacityCalculator(int maxVirtualThreads,
                                        int minSafetyThreshold,
                                        double maxJerkLimit,
                                        int minPermits) {
        if (maxVirtualThreads <= 0) {
            throw new IllegalArgumentException("maxVirtualThreads 必须大于 0");
        }
        if (minSafetyThreshold <= 0 || minSafetyThreshold > maxVirtualThreads) {
            throw new IllegalArgumentException("minSafetyThreshold 必须在 [1, maxVirtualThreads] 内");
        }
        if (minPermits <= 0 || minPermits > minSafetyThreshold) {
            throw new IllegalArgumentException("minPermits 必须在 [1, minSafetyThreshold] 内");
        }
        if (!Double.isFinite(maxJerkLimit) || maxJerkLimit <= 0.0) {
            throw new IllegalArgumentException("maxJerkLimit 必须为正的有限数");
        }
        this.maxVirtualThreads = maxVirtualThreads;
        this.minSafetyThreshold = minSafetyThreshold;
        this.minPermits = minPermits;
        this.maxJerkLimit = maxJerkLimit;
        this.latest = coldStartForecast();
    }

    /**
     * 输入一个负载采样并计算最新预测快照。
     *
     * <p>本方法不是线程安全的，必须由单一采样线程串行调用。公式中的
     * {@code C(t)} 应为“当前活跃虚拟线程数 + 任务积压数”。</p>
     *
     * @param observedLoad     负载采样值 C(t)，必须为有限的非负数
     * @param sampledAtMillis  采样时刻
     * @return 本次计算得到的不可变快照，同时写入 volatile 字段
     */
    public CapacityForecast update(double observedLoad, long sampledAtMillis) {
        if (!Double.isFinite(observedLoad) || observedLoad < 0.0) {
            throw new IllegalArgumentException("observedLoad 必须为有限的非负数");
        }

        // ---- 公式 1：数据平滑（EMA）----
        // EMA(t) = 0.3 * C(t) + 0.7 * EMA(t-1)
        final double emaT;
        if (!initialized) {
            // 冷启动时没有 EMA(t-1)，以首个采样值作为初值，避免人为衰减。
            emaT = observedLoad;
        } else {
            emaT = EMA_ALPHA * observedLoad + (1.0 - EMA_ALPHA) * ema;
        }

        // ---- 公式 2：离散导数 ----
        // v(t) = EMA(t) - EMA(t-1)
        final double velocity = initialized ? (emaT - ema) : 0.0;

        // a(t) = EMA(t) - 2 * EMA(t-1) + EMA(t-2)
        // 至少需要 3 个 EMA 样本才能得到二阶导，样本不足时置 0。
        final double acceleration = (initialized && sequence >= 2L)
                ? (emaT - 2.0 * ema + emaMinusOne)
                : 0.0;

        // jerk(t) = a(t) - a(t-1)
        // 至少需要 4 个 EMA 样本才能得到三阶导，样本不足时置 0。
        final double jerk = sequence >= 3L ? (acceleration - previousAcceleration) : 0.0;

        // ---- 公式 4 的前置输入：最近 N=5 个采样点的标准差 σ ----
        appendWindow(loadWindow, observedLoad);
        final double standardDeviation = standardDeviation(loadWindow);
        final boolean noiseDominated = standardDeviation > NOISE_THRESHOLD;

        // ---- 公式 3 / 公式 4：泰勒预测与动态阶数裁剪 ----
        final double forecastLoad;
        if (noiseDominated) {
            // 皮亚诺余项约束：σ > 3.0 时噪声主导，放弃二阶加速度项。
            // predict(t+5) = EMA(t) + v(t) * 5
            forecastLoad = emaT + velocity * FORECAST_HORIZON_SECONDS;
        } else {
            // 泰勒展开：predict(t+5) = EMA(t) + v(t)*5 + 0.5*a(t)*25
            forecastLoad = emaT
                    + velocity * FORECAST_HORIZON_SECONDS
                    + 0.5 * acceleration * HORIZON_SQUARED;
        }

        // ---- 公式 5：拉格朗日安全边际（绝对误差上界）----
        appendWindow(jerkWindow, jerk);
        final double observedMaxJerk = maxAbsolute(jerkWindow);
        final double effectiveMaxJerk = Math.min(observedMaxJerk, maxJerkLimit);
        // R_bound = (M / 6.0) * 125
        final double lagrangeErrorBound =
                (effectiveMaxJerk / THIRD_ORDER_FACTORIAL) * HORIZON_CUBED;
        // safetyThreshold = max(MAX_VIRTUAL_THREADS - R_bound, MIN_SAFETY_THRESHOLD)
        final double safetyThreshold = Math.max(
                maxVirtualThreads - lagrangeErrorBound,
                minSafetyThreshold);

        // 工程层：红线向下取整，得到 Semaphore 可使用的整数上限。
        final int safetyPermitLimit = clamp(
                (int) Math.floor(safetyThreshold),
                minSafetyThreshold,
                maxVirtualThreads);

        // 工程层：预测负载向上取整得到目标许可，并钳制在 [minPermits, safetyPermitLimit]。
        final double predictedPermits = Math.ceil(Math.max(0.0, forecastLoad));
        final int targetPermits = predictedPermits >= safetyPermitLimit
                ? safetyPermitLimit
                : Math.max(minPermits, (int) predictedPermits);

        final CapacityForecast forecast = new CapacityForecast(
                ++sequence,
                sampledAtMillis,
                (int) Math.min(Integer.MAX_VALUE, Math.round(observedLoad)),
                emaT,
                velocity,
                acceleration,
                jerk,
                standardDeviation,
                noiseDominated,
                forecastLoad,
                observedMaxJerk,
                effectiveMaxJerk,
                lagrangeErrorBound,
                safetyThreshold,
                safetyPermitLimit,
                targetPermits,
                maxVirtualThreads,
                minSafetyThreshold);

        // 状态推进：ema 变为 EMA(t)，emaMinusOne 变为 EMA(t-1)。
        emaMinusOne = ema;
        ema = emaT;
        previousAcceleration = acceleration;
        initialized = true;

        latest = forecast;
        return forecast;
    }

    /**
     * 返回最新快照。
     *
     * @return 最新快照；构造完成即返回冷启动快照，永不为 null
     */
    public CapacityForecast latest() {
        return latest;
    }

    /**
     * 冷启动快照：没有历史样本时不做预缩容，许可目标取最大虚拟线程数，
     * 由第一个真实采样周期开始进入预测控制。
     */
    private CapacityForecast coldStartForecast() {
        return new CapacityForecast(
                0L,
                0L,
                0,
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                false,
                0.0,
                0.0,
                0.0,
                0.0,
                maxVirtualThreads,
                maxVirtualThreads,
                maxVirtualThreads,
                maxVirtualThreads,
                minSafetyThreshold);
    }

    private static void appendWindow(ArrayDeque<Double> window, double value) {
        window.addLast(value);
        while (window.size() > NOISE_WINDOW) {
            window.removeFirst();
        }
    }

    /**
     * 计算总体标准差：{@code sqrt(Σ(x - mean)^2 / n)}。样本不足 2 个时返回 0。
     */
    private static double standardDeviation(ArrayDeque<Double> window) {
        final int count = window.size();
        if (count < 2) {
            return 0.0;
        }
        double sum = 0.0;
        for (double value : window) {
            sum += value;
        }
        final double mean = sum / count;
        double squared = 0.0;
        for (double value : window) {
            final double delta = value - mean;
            squared += delta * delta;
        }
        return Math.sqrt(squared / count);
    }

    private static double maxAbsolute(ArrayDeque<Double> window) {
        double max = 0.0;
        for (double value : window) {
            final double absolute = Math.abs(value);
            if (absolute > max) {
                max = absolute;
            }
        }
        return max;
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }
}