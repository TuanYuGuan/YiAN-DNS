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

package com.example.dns.upstream.scheduler;


/**
 * 积分健康加成因子 {@code b_i} 的连续 sigmoid 计算器。
 *
 * <h2>数学定义（严格按给定公式）</h2>
 * <pre>{@code
 * h_i = 积分窗口内健康秒数占比，范围 [0, 1]
 * b_i = bMin + (bMax - bMin) * sigmoid(k * (h_i - threshold))
 * sigmoid(x) = 1 / (1 + exp(-x))
 * }</pre>
 *
 * <h2>默认参数</h2>
 * <ul>
 *   <li>{@code bMin = 1.0}：最低加成，h_i 远低于阈值时趋近于 1.0（无加成）；</li>
 *   <li>{@code bMax = 1.2}：最高加成，h_i 远高于阈值时趋近于 1.2（与旧布尔阶跃上限一致）；</li>
 *   <li>{@code threshold = 0.9}：sigmoid 中心点，h_i = 0.9 时加成恰为区间中点 1.1；</li>
 *   <li>{@code k = 15.0}：陡峭度，h_i 每偏离阈值 1/15 ≈ 0.0667 个 logit 单位即改变约 e 倍赔率。</li>
 * </ul>
 *
 * <h2>取值边界（数学保证）</h2>
 * <p>{@code sigmoid(x) ∈ (0, 1)} 对任意有限 x 都成立，因此未 clamp 的结果严格落在
 * {@code (bMin, bMax)} 开区间内；唯一可能越界的来源是浮点舍入（乘积恰好被舍入到 bMax）。
 * {@link #bonus(double, double, double, double, double)} 在返回前统一做
 * {@code clamp(bonus, bMin, bMax)} 与有限性兜底，保证绝不溢出默认区间 [1.0, 1.2]。</p>
 *
 * <h2>与旧布尔阶跃的关系（对比字段，压测用）</h2>
 * <p>旧实现：窗口满且全健康时 {@code b = 1.2}，否则 {@code b = 1.0}。
 * 该阶跃值由 {@link #legacyStepBonus(boolean)} / {@link #sample(double, boolean)}
 * 原样保留，写入 {@link BonusSample#legacyBonus()} 与调度器 DEBUG 日志，
 * 便于压测时对比“阶跃 vs 连续”的权重差异；它不再参与 Softmax。</p>
 *
 * <h2>线程安全</h2>
 * <p>本类全部为静态纯函数，无可变状态，可被后台采样线程与测试直接调用。</p>
 */
public final class IntegralHealthBonus {

    /** 默认最低加成：h_i → 0 时 b_i → 1.0。 */
    public static final double DEFAULT_BONUS_MIN = 1.0;

    /** 默认最高加成：h_i → 1 时 b_i → 1.2（与旧布尔阶跃的上限一致）。 */
    public static final double DEFAULT_BONUS_MAX = 1.2;

    /** 默认健康占比阈值：sigmoid 中心点，h_i = 0.9 时加成恰为中点 1.1。 */
    public static final double DEFAULT_HEALTH_THRESHOLD = 0.9;

    /** 默认陡峭度 k：h_i 偏离阈值 1/15 时 sigmoid 改变约 e 倍赔率。 */
    public static final double DEFAULT_SIGMOID_GAIN = 15.0;

    private IntegralHealthBonus() {
    }

    /**
     * 数值稳定的 sigmoid：{@code 1 / (1 + exp(-x))}。
     *
     * <p>按 x 的符号分支，避免 {@code exp(-x)} 在 x 为大负数时上溢为
     * {@link Double#POSITIVE_INFINITY}：</p>
     * <ul>
     *   <li>x ≥ 0：{@code 1 / (1 + exp(-x))}，exp 参数 ≤ 0，不会上溢；</li>
     *   <li>x &lt; 0：{@code exp(x) / (1 + exp(x))}，与上式代数等价，exp 参数 &lt; 0 同样不会上溢。</li>
     * </ul>
     *
     * @param x 自变量；允许 {@code ±Infinity}（分别返回 1.0 / 0.0）
     * @return sigmoid 值，数学上位于 (0, 1)
     */
    public static double sigmoid(double x) {
        if (Double.isNaN(x)) {
            return Double.NaN;
        }
        if (x >= 0.0) {
            double e = Math.exp(-x);
            return 1.0 / (1.0 + e);
        }
        double e = Math.exp(x);
        return e / (1.0 + e);
    }

    /**
     * 使用默认参数（bMin=1.0、bMax=1.2、threshold=0.9、k=15.0）计算连续积分加成。
     *
     * @param healthRatio 积分窗口内健康占比 h_i，必须为 [0, 1] 内的有限值
     * @return 连续加成 b_i，严格落在 [1.0, 1.2]
     */
    public static double bonus(double healthRatio) {
        return bonus(healthRatio,
                DEFAULT_BONUS_MIN, DEFAULT_BONUS_MAX,
                DEFAULT_HEALTH_THRESHOLD, DEFAULT_SIGMOID_GAIN);
    }

    /**
     * 连续 sigmoid 积分加成：
     * {@code b_i = bMin + (bMax - bMin) * sigmoid(k * (h_i - threshold))}。
     *
     * <p>参数校验（全部在计算前完成，非法输入不进入运算）：</p>
     * <ul>
     *   <li>{@code healthRatio} 必须有限；NaN / ±Infinity 抛 {@link IllegalArgumentException}；</li>
     *   <li>{@code healthRatio} 越出 [0, 1] 时做防御性钳位（理论上 {@link NodeMetrics#healthRatio()}
     *       不会越界，钳位只吸收浮点尾差），不抛异常；</li>
     *   <li>{@code bonusMin ≥ 1.0}、{@code bonusMax ≥ bonusMin} 且两者均有限；
     *       下界 1.0 保证积分加成只奖励不惩罚（logit 上的 {@code ln(b_i) ≥ 0}）；</li>
     *   <li>{@code threshold ∈ [0, 1]}；</li>
     *   <li>{@code sigmoidGain > 0} 且有限。</li>
     * </ul>
     *
     * @param healthRatio 积分窗口内健康占比 h_i
     * @param bonusMin    最低加成 bMin，必须 ≥ 1.0
     * @param bonusMax    最高加成 bMax，必须 ≥ bMin
     * @param threshold   健康占比阈值，必须 ∈ [0, 1]
     * @param sigmoidGain 陡峭度 k，必须 > 0
     * @return 连续加成 b_i，clamp 后严格落在 [bMin, bMax]
     */
    public static double bonus(double healthRatio,
                               double bonusMin,
                               double bonusMax,
                               double threshold,
                               double sigmoidGain) {
        validateParameters(bonusMin, bonusMax, threshold, sigmoidGain);
        if (Double.isNaN(healthRatio) || !Double.isFinite(healthRatio)) {
            throw new IllegalArgumentException("healthRatio 必须为有限值: " + healthRatio);
        }
        double ratio = clamp(healthRatio, 0.0, 1.0);
        double x = sigmoidGain * (ratio - threshold);
        double sigmoid = sigmoid(x);
        if (Double.isNaN(sigmoid)) {
            throw new IllegalStateException("sigmoid 计算得到 NaN，检查参数: x=" + x);
        }
        double bonus = bonusMin + (bonusMax - bonusMin) * sigmoid;
        return clamp(bonus, bonusMin, bonusMax);
    }

    /**
     * 旧布尔阶跃加成（对比字段，不参与 Softmax）：
     * 窗口满且全健康时为 1.2，否则为 1.0。
     *
     * @param consecutivelyHealthy {@link NodeMetrics#consecutivelyHealthy()} 的返回值
     * @return 1.2 或 1.0
     */
    public static double legacyStepBonus(boolean consecutivelyHealthy) {
        return consecutivelyHealthy ? DEFAULT_BONUS_MAX : DEFAULT_BONUS_MIN;
    }

    /**
     * 生成一条对比样本：连续加成 + 旧布尔阶跃加成，供压测日志与断言使用。
     *
     * @param healthRatio         积分窗口健康占比
     * @param consecutivelyHealthy 旧布尔连续健康判定
     * @return 不可变对比样本
     */
    public static BonusSample sample(double healthRatio, boolean consecutivelyHealthy) {
        return sample(healthRatio, consecutivelyHealthy,
                DEFAULT_BONUS_MIN, DEFAULT_BONUS_MAX,
                DEFAULT_HEALTH_THRESHOLD, DEFAULT_SIGMOID_GAIN);
    }

    /**
     * 生成一条对比样本（自定义参数版本）。
     *
     * @param healthRatio          积分窗口健康占比
     * @param consecutivelyHealthy  旧布尔连续健康判定
     * @param bonusMin             最低加成 bMin
     * @param bonusMax             最高加成 bMax
     * @param threshold            健康占比阈值
     * @param sigmoidGain          陡峭度 k
     * @return 不可变对比样本
     */
    public static BonusSample sample(double healthRatio,
                                     boolean consecutivelyHealthy,
                                     double bonusMin,
                                     double bonusMax,
                                     double threshold,
                                     double sigmoidGain) {
        validateParameters(bonusMin, bonusMax, threshold, sigmoidGain);
        double continuous = bonus(healthRatio, bonusMin, bonusMax, threshold, sigmoidGain);
        double legacy = consecutivelyHealthy ? bonusMax : bonusMin;
        return new BonusSample(clamp(healthRatio, 0.0, 1.0), continuous, legacy,
                consecutivelyHealthy);
    }

    /**
     * 校验积分加成参数；非法参数立即抛 {@link IllegalArgumentException}。
     *
     * @param bonusMin    最低加成 bMin
     * @param bonusMax    最高加成 bMax
     * @param threshold   健康占比阈值
     * @param sigmoidGain 陡峭度 k
     */
    public static void validateParameters(double bonusMin,
                                          double bonusMax,
                                          double threshold,
                                          double sigmoidGain) {

        if (!Double.isFinite(bonusMin) || bonusMin < DEFAULT_BONUS_MIN) {
            throw new IllegalArgumentException("bonusMin 必须为 >= 1.0 的有限值: " + bonusMin);
        }
        if (!Double.isFinite(bonusMax) || bonusMax < bonusMin) {
            throw new IllegalArgumentException("bonusMax 必须为 >= bonusMin 的有限值: " + bonusMax);
        }
        if (!Double.isFinite(threshold) || threshold < 0.0 || threshold > 1.0) {
            throw new IllegalArgumentException("threshold 必须在 [0, 1] 内: " + threshold);
        }
        if (!Double.isFinite(sigmoidGain) || !(sigmoidGain > 0.0)) {
            throw new IllegalArgumentException("sigmoidGain 必须为 > 0 的有限值: " + sigmoidGain);
        }
    }

    private static double clamp(double value, double min, double max) {
        if (value < min) {
            return min;
        }
        return Math.min(value, max);
    }

    /**
     * 单节点单周期的积分加成对比样本。
     *
     * @param healthRatio     积分窗口健康占比 h_i（已钳位到 [0, 1]）
     * @param continuousBonus 连续 sigmoid 加成 b_i（参与 Softmax）
     * @param legacyBonus     旧布尔阶跃加成（仅对比，不参与 Softmax）
     * @param legacyHealthy   旧布尔连续健康判定
     */
    public record BonusSample(double healthRatio,
                              double continuousBonus,
                              double legacyBonus,
                              boolean legacyHealthy) {
    }
}