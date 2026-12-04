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

import java.util.concurrent.atomic.AtomicReference;
import java.util.function.DoubleSupplier;

/**
 * MLP 推理引擎：7 维输入 → 16 节点隐藏层（ReLU）→ 1 个线性输出（归一化解析次数）→ 反归一化。
 *
 * <p><b>动态标尺（本轮重构）</b>：反归一化与计数类特征归一化共用
 * {@link CalibrationEngine#currentLabelMax()}。{@link #predictHourlyCount} 每拍入口
 * 调用一次 {@code labelMaxSupplier.getAsDouble()} 取快照，贯穿本次特征提取与输出换算——
 * 滚动校正即使在两拍之间原子替换标尺，单拍内也绝不出现新旧两把尺（需求一致性约束）。</p>
 *
 * <p><b>零 GC 抖动设计</b>：前向传播的隐藏层激活值走 {@code ThreadLocal<float[]>} 缓冲，
 * 推理循环内不新分配任何对象；特征数组同样复用调用方持有的缓冲（由本引擎的
 * {@link #predictHourlyCount} 内部 ThreadLocal 提供）。一次前向总计
 * 7×16 + 16 ≈ 128 次乘加，全部 for 循环、原生数组访问。</p>
 *
 * <p><b>权重热替换（无锁、零等待）</b>：模型引用放在 {@link AtomicReference}，
 * 在线学习线程用 {@link #replaceModel} 一次性 {@code set} 全新的不可变 {@link MlpModel}；
 * 推理线程每次前向只读一次引用，读到替换前后的任一版本都是自洽整体。
 * DNS 查询主链路根本不经过本类（预测由后台每小时触发），管理 API 读到的也是
 * 预计算快照——推理引擎本身即便被高频调用也无锁。</p>
 */
public final class MlpInferenceEngine {

    /** ThreadLocal 缓冲布局：[0..6]=归一化输入，[7..22]=隐藏层激活。一次分配终身复用。 */
    private static final int SCRATCH_LENGTH = MlpModel.INPUT_SIZE + MlpModel.HIDDEN_SIZE;

    private static final ThreadLocal<float[]> SCRATCH = new ThreadLocal<>();

    private final AtomicReference<MlpModel> modelRef;
    /** 动态极值源（CalibrationEngine::currentLabelMax）；null 语义=沿当前模型静态 labelMax。 */
    private final DoubleSupplier labelMaxSupplier;

    public MlpInferenceEngine(MlpModel initial) {
        this(initial, null);
    }

    /**
     * @param initial          启动模型（权重与静态回退标尺）
     * @param labelMaxSupplier 动态极值源；null 时回退为"跟随当前模型的静态 labelMax"
     */
    public MlpInferenceEngine(MlpModel initial, DoubleSupplier labelMaxSupplier) {
        if (initial == null) {
            throw new IllegalArgumentException("initial model is required");
        }
        this.modelRef = new AtomicReference<>(initial);
        this.labelMaxSupplier = labelMaxSupplier;
    }

    /** 当前生效模型（快照读取，供学习线程取基准权重）。 */
    public MlpModel model() {
        return modelRef.get();
    }

    /**
     * 当前生效的动态极值（训练集构建/推理共用入口）。
     * 供应商异常或脏值（NaN/Inf/≤0）回落当前模型静态 labelMax，绝不产出非法标尺。
     */
    public double currentLabelMax() {
        if (labelMaxSupplier == null) {
            return modelRef.get().labelMax();
        }
        double cap;
        try {
            cap = labelMaxSupplier.getAsDouble();
        } catch (RuntimeException e) {
            return modelRef.get().labelMax();
        }
        if (!Double.isFinite(cap) || cap <= 0.0) {
            return modelRef.get().labelMax();
        }
        return cap;
    }

    /**
     * 原子热替换模型权重：学习线程在后台把新权重完整构建后调用一次；
     * 推理线程下一次前向即见新模型，无锁、无中转、无等待。
     *
     * @param next 已通过构造校验的新模型
     */
    public void replaceModel(MlpModel next) {
        if (next == null) {
            throw new IllegalArgumentException("next model is required");
        }
        modelRef.set(next);
    }

    /**
     * 端到端预测：提取目标小时 7 维特征 → 前向传播 → 反归一化。
     *
     * @param targetHour 预测目标小时（epoch 小时桶）
     * @param collector  小时时序数据源（环形缓冲）
     * @return 下一个小时的总解析次数预测（非负，long）
     */
    public long predictHourlyCount(long targetHour, TimeSeriesCollector collector) {
        MlpModel model = modelRef.get();
        // 每拍一次标尺快照：特征归一化与输出反归一化贯穿同值（滚动校正两拍间隙替换互不干扰）
        final double labelMax = currentLabelMax();
        float[] buf = scratch();
        FeatureExtractor.extractNormalized(targetHour, collector.lookup(),
                collector.weekHistoryAvailable(), model, labelMax, buf);
        double normalized = forward(model, buf);
        return Math.round(model.denormalizeOutput(normalized, labelMax));
    }

    /**
     * 前向传播（输入必须是本引擎 ThreadLocal 缓冲，布局 [7 特征][16 隐藏]）。
     * 循环内零分配：权重/偏置全部来自不可变模型数组，激活原地写入 buf 后半段。
     */
    private static double forward(MlpModel model, float[] buf) {
        float[][] w1 = model.hiddenWeights();
        float[] b1 = model.hiddenBiases();
        float[] w2 = model.outputWeights();
        final int inputSize = MlpModel.INPUT_SIZE;
        final int hiddenSize = MlpModel.HIDDEN_SIZE;
        int hiddenBase = inputSize;
        // 隐藏层：加权和 + ReLU
        for (int h = 0; h < hiddenSize; h++) {
            float[] row = w1[h];
            double sum = b1[h];
            for (int i = 0; i < inputSize; i++) {
                sum += row[i] * buf[i];
            }
            buf[hiddenBase + h] = sum > 0.0f ? (float) sum : 0.0f;
        }
        // 输出层：线性
        double out = model.outputBias();
        for (int h = 0; h < hiddenSize; h++) {
            out += w2[h] * buf[hiddenBase + h];
        }
        // 线性单元允许轻微越界，钳回 [0,1] 再交给反归一化
        if (out < 0.0) {
            return 0.0;
        }
        return out > 1.0 ? 1.0 : out;
    }

    /** 取当前线程缓冲；首次访问按固定尺寸分配一次，之后终身复用。 */
    private static float[] scratch() {
        float[] buf = SCRATCH.get();
        if (buf == null || buf.length != SCRATCH_LENGTH) {
            buf = new float[SCRATCH_LENGTH];
            SCRATCH.set(buf);
        }
        return buf;
    }
}