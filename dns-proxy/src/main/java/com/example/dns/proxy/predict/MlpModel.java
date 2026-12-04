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

/**
 * 3 层 MLP 模型参数（输入层 7 → 隐藏层 16 ReLU → 输出层 1 Linear），不可变值对象。
 *
 * <p>发布协议：本对象一经构造，数组内容视为常量——在线学习线程绝不做原地修改，
 * 而是在局部完整构建新实例后通过 {@code AtomicReference<MlpModel>} 一次性替换
 * （同 {@code ReloadableZoneManager} 的 volatile 快照口径）；推理线程读到旧模型或
 * 新模型都是自洽整体，不存在"半新半旧"权重的中间态。</p>
 *
 * <p>归一化约定（训练与推理两端共用，量级百万级解析次数必须在归一化空间内计算）：</p>
 * <ul>
 *   <li>输入：{@code xNorm[i] = (raw[i] - inputMin[i]) / (inputMax[i] - inputMin[i])}，钳制 [0,1]；</li>
 *   <li>输出：线性单元产出 [0,1] 空间预测值，反归一化
 *       {@code count = y * (labelMax - labelMin) + labelMin}。</li>
 * </ul>
 *
 * @param hiddenWeights 隐藏层权重，[HIDDEN_SIZE][INPUT_SIZE]，行=神经元、列=输入特征
 * @param hiddenBiases  隐藏层偏置，[HIDDEN_SIZE]
 * @param outputWeights 输出层权重，[HIDDEN_SIZE]
 * @param outputBias    输出层偏置
 * @param inputMin      7 维输入的 Min-Max 下界（训练集统计常量）
 * @param inputMax      7 维输入的 Min-Max 上界（训练集统计常量）
 * @param labelMin      小时解析次数标签下界（反归一化用）
 * @param labelMax      小时解析次数标签上界（百万级量纲锚点）
 */
public record MlpModel(float[][] hiddenWeights, float[] hiddenBiases,
                       float[] outputWeights, float outputBias,
                       float[] inputMin, float[] inputMax,
                       float labelMin, float labelMax) {

    /** 输入特征维度：prev1h、recent3h_mean、sin_hour、cos_hour、sin_day、cos_day、hist7d_avg。 */
    public static final int INPUT_SIZE = 7;
    /** 隐藏层节点数（ReLU）。 */
    public static final int HIDDEN_SIZE = 16;

    /**
     * 构造校验：维度必须严格为 7×16 两层结构，归一化区间必须正序且计数区间宽度 > 0。
     * 任何不合规模型在装配/热替换入口即被拒绝，绝不允许流入推理链路。
     */
    public MlpModel {
        if (hiddenWeights == null || hiddenWeights.length != HIDDEN_SIZE) {
            throw new IllegalArgumentException("hiddenWeights must be 16 rows, got "
                    + (hiddenWeights == null ? "null" : hiddenWeights.length));
        }
        for (int row = 0; row < HIDDEN_SIZE; row++) {
            if (hiddenWeights[row] == null || hiddenWeights[row].length != INPUT_SIZE) {
                throw new IllegalArgumentException("hiddenWeights row " + row
                        + " must have " + INPUT_SIZE + " columns");
            }
        }
        if (hiddenBiases == null || hiddenBiases.length != HIDDEN_SIZE) {
            throw new IllegalArgumentException("hiddenBiases must have " + HIDDEN_SIZE + " entries");
        }
        if (outputWeights == null || outputWeights.length != HIDDEN_SIZE) {
            throw new IllegalArgumentException("outputWeights must have " + HIDDEN_SIZE + " entries");
        }
        if (inputMin == null || inputMin.length != INPUT_SIZE
                || inputMax == null || inputMax.length != INPUT_SIZE) {
            throw new IllegalArgumentException("inputMin/inputMax must have " + INPUT_SIZE + " entries");
        }
        for (int i = 0; i < INPUT_SIZE; i++) {
            if (inputMax[i] <= inputMin[i]) {
                throw new IllegalArgumentException("inputMax must exceed inputMin at feature " + i);
            }
        }
        if (labelMax <= labelMin) {
            throw new IllegalArgumentException("labelMax must exceed labelMin");
        }
    }

    /** 输入特征归一化（Min-Max，钳制 [0,1]；区间退化或 NaN 输入返回 0，绝不让脏值进网络）。 */
    public float normalizeInput(double raw, int featureIndex) {
        double span = inputMax[featureIndex] - inputMin[featureIndex];
        if (Double.isNaN(raw) || span <= 0.0) {
            return 0.0f;
        }
        double value = (raw - inputMin[featureIndex]) / span;
        if (value < 0.0) {
            return 0.0f;
        }
        return value > 1.0 ? 1.0f : (float) value;
    }

    /** 输出反归一化：[0,1] 空间线性值 → 真实小时解析次数；负预测钳制为 0（解析量非负）。 */
    public double denormalizeOutput(double normalized) {
        if (Double.isNaN(normalized)) {
            return 0.0;
        }
        double raw = normalized * (labelMax - labelMin) + labelMin;
        return raw < 0.0 ? 0.0 : raw;
    }

    /**
     * 计数类特征（prev1h / recent3h_mean / hist7d_avg）动态标尺归一化：
     * {@code [labelMin, effectiveLabelMax] → [0,1]}，钳制越界。
     *
     * <p>{@code effectiveLabelMax} 必须由调用方<b>每拍读一次</b>
     * {@code CalibrationEngine#currentLabelMax()}（AtomicReference.get）并贯穿同一次
     * 特征提取与反归一化——滚动校正替换标尺的瞬间，同一拍内训练/推理绝不混用新旧两把尺
     * （需求"新参数写入之前继续用老参数"的一致性落点）。</p>
     *
     * <p>数学防溢出：NaN、±Infinity、非正上界一律返回 0.0f——脏值永不可进网络。</p>
     *
     * @param raw               计数原始值（非负；负值视为缺失归 0）
     * @param effectiveLabelMax 当前生效的动态极值
     * @return [0,1] 归一化值
     */
    public float normalizeCountFeature(double raw, double effectiveLabelMax) {
        if (!Double.isFinite(raw) || raw <= 0.0
                || !Double.isFinite(effectiveLabelMax) || effectiveLabelMax <= labelMin) {
            return 0.0f;
        }
        double value = (raw - labelMin) / (effectiveLabelMax - labelMin);
        if (value <= 0.0) {
            return 0.0f;
        }
        return value >= 1.0 ? 1.0f : (float) value;
    }

    /**
     * 输出反归一化（动态标尺版）：{@code y×(effectiveLabelMax-labelMin)+labelMin}。
     * NaN/Infinity/非法上界返回 0.0（绝不让脏值变预测量）。
     *
     * @param normalized        [0,1] 钳制后的归一化预测
     * @param effectiveLabelMax 当前生效的动态极值
     * @return 真实小时解析次数（非负）
     */
    public double denormalizeOutput(double normalized, double effectiveLabelMax) {
        if (!Double.isFinite(normalized)
                || !Double.isFinite(effectiveLabelMax) || effectiveLabelMax <= labelMin) {
            return 0.0;
        }
        double raw = normalized * (effectiveLabelMax - labelMin) + labelMin;
        return raw < 0.0 ? 0.0 : raw;
    }
}