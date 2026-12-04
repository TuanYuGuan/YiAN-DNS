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

import java.util.function.BooleanSupplier;

/**
 * 纯 Java 全批量 SGD 在线训练器（7→16(ReLU)→1(Linear)，MSE 损失，归一化空间）。
 *
 * <p>训练规模极小：样本 ≤336（14 天小时粒度）、参数 7×16+16+16+1=145，
 * 单轮全梯度约 336×2×145 ≈ 10 万次浮点乘加——即使 24 轮也只是毫秒级 CPU。
 * 真正的开销在数据集构建（SQLite 读），因此训练必须只发生在低谷期；
 * 每轮开始前检查 {@code abort}（QPS 抬升即放弃本轮结果，旧权重原样保留）。</p>
 *
 * <p>本类不做任何对象级封装：矩阵运算全部为显式 {@code for} 循环 + 原生数组，
 * 循环体内零 new（激活缓存/梯度累加器在训练入口一次性分配）。
 * 输出是全新的不可变 {@link MlpModel}，由调度器经
 * {@code AtomicReference} 原子发布——与 {@link MlpInferenceEngine} 的热替换协议配套。</p>
 */
public final class MlpOnlineTrainer {

    /** 学习率（归一化空间小网络经验值，配全批均值梯度）。 */
    public static final double LEARNING_RATE = 0.05D;
    /** 最大轮数。 */
    public static final int MAX_EPOCHS = 24;
    /** MSE 收敛提前停止阈值。 */
    public static final double EPSILON = 0.0001D;

    /**
     * 一次训练的结果。
     *
     * @param model   训练后的全新不可变模型（归一化区间沿用基准模型，两端同尺）
     * @param mse     最后一轮全批 MSE（归一化空间）
     * @param epochs  实际执行轮数
     * @param samples 有效样本数
     */
    public record TrainResult(MlpModel model, double mse, int epochs, int samples) {
    }

    private MlpOnlineTrainer() {
    }

    /**
     * 从基准权重出发做全批梯度下降。
     *
     * @param base  当前生效模型（初始权重与归一化尺）
     * @param xs    [samples][7] 已归一化特征（Min-Max 与推理端一致）
     * @param ys    [samples] 已归一化标签（真实小时解析量 → [0,1]）
     * @param abort 中断探针（如"QPS 已抬升回高峰"）：每轮开始与参数更新前检查
     * @return 训练结果；被中断/样本非法返回 null（调用方不得替换线上模型）
     */
    public static TrainResult train(MlpModel base, float[][] xs, float[] ys, BooleanSupplier abort) {
        final int n = xs == null ? 0 : xs.length;
        if (n == 0 || ys == null || ys.length != n) {
            return null;
        }
        final int inputSize = MlpModel.INPUT_SIZE;
        final int hiddenSize = MlpModel.HIDDEN_SIZE;

        // 工作副本：从当前线上权重起步（增量修正而非推倒重训，冷启动外永不发散）
        float[][] w1 = new float[hiddenSize][inputSize];
        for (int h = 0; h < hiddenSize; h++) {
            for (int i = 0; i < inputSize; i++) {
                w1[h][i] = base.hiddenWeights()[h][i];
            }
        }
        float[] b1 = new float[hiddenSize];
        System.arraycopy(base.hiddenBiases(), 0, b1, 0, hiddenSize);
        float[] w2 = new float[hiddenSize];
        System.arraycopy(base.outputWeights(), 0, w2, 0, hiddenSize);
        float b2 = base.outputBias();

        // 一次性分配的循环复用缓冲（循环体内零 new）
        float[] hiddenCache = new float[hiddenSize];
        float[] gradW1 = new float[hiddenSize * inputSize];
        float[] gradB1 = new float[hiddenSize];
        float[] gradW2 = new float[hiddenSize];
        double gradB2;
        float yClamp;

        double previousMse = Double.MAX_VALUE;
        double mse = Double.MAX_VALUE;
        int executedEpochs = 0;
        for (int epoch = 1; epoch <= MAX_EPOCHS; epoch++) {
            if (abort != null && abort.getAsBoolean()) {
                return null;
            }
            for (int i = 0; i < gradW1.length; i++) {
                gradW1[i] = 0.0f;
            }
            for (int h = 0; h < hiddenSize; h++) {
                gradB1[h] = 0.0f;
                gradW2[h] = 0.0f;
            }
            gradB2 = 0.0;
            double loss = 0.0;
            for (int s = 0; s < n; s++) {
                float[] x = xs[s];
                // 前向（激活写入复用缓存）
                for (int h = 0; h < hiddenSize; h++) {
                    float[] rowW1 = w1[h];
                    double sum = b1[h];
                    for (int i = 0; i < inputSize; i++) {
                        sum += rowW1[i] * x[i];
                    }
                    hiddenCache[h] = sum > 0.0f ? (float) sum : 0.0f;
                }
                double out = b2;
                for (int h = 0; h < hiddenSize; h++) {
                    out += w2[h] * hiddenCache[h];
                }
                if (out < 0.0) {
                    out = 0.0;
                } else if (out > 1.0) {
                    out = 1.0;
                }
                yClamp = ys[s] < 0.0f ? 0.0f : (ys[s] > 1.0f ? 1.0f : ys[s]);
                double delta = out - yClamp;
                loss += delta * delta;
                double deltaOut = 2.0 * delta;
                // 反向：输出层
                gradB2 += deltaOut;
                for (int h = 0; h < hiddenSize; h++) {
                    gradW2[h] += (float) deltaOut * hiddenCache[h];
                }
                // 反向：隐藏层（ReLU 门控：激活为 0 处梯度截断）
                for (int h = 0; h < hiddenSize; h++) {
                    if (hiddenCache[h] <= 0.0f) {
                        continue;
                    }
                    double deltaHidden = deltaOut * w2[h];
                    gradB1[h] += (float) deltaHidden;
                    int gradRow = h * inputSize;
                    for (int i = 0; i < inputSize; i++) {
                        gradW1[gradRow + i] += (float) deltaHidden * x[i];
                    }
                }
            }
            mse = loss / n;
            executedEpochs = epoch;
            if (Math.abs(previousMse - mse) < EPSILON) {
                break;
            }
            previousMse = mse;
            if (epoch == MAX_EPOCHS) {
                // 最后一轮只评估不更新，保存的即是评估过损失的权重
                break;
            }
            if (abort != null && abort.getAsBoolean()) {
                return null;
            }
            // 全批均值梯度更新
            double scale = LEARNING_RATE / n;
            for (int h = 0; h < hiddenSize; h++) {
                b1[h] -= (float) (scale * gradB1[h]);
                w2[h] -= (float) (scale * gradW2[h]);
                int gradRow = h * inputSize;
                float[] rowW1 = w1[h];
                for (int i = 0; i < inputSize; i++) {
                    rowW1[i] -= (float) (scale * gradW1[gradRow + i]);
                }
            }
            b2 -= (float) (scale * gradB2);
        }

        float[][] finalW1 = new float[hiddenSize][inputSize];
        for (int h = 0; h < hiddenSize; h++) {
            for (int i = 0; i < inputSize; i++) {
                finalW1[h][i] = w1[h][i];
            }
        }
        float[] finalB1 = new float[hiddenSize];
        System.arraycopy(b1, 0, finalB1, 0, hiddenSize);
        float[] finalW2 = new float[hiddenSize];
        System.arraycopy(w2, 0, finalW2, 0, hiddenSize);
        MlpModel trained = new MlpModel(finalW1, finalB1, finalW2, b2,
                base.inputMin(), base.inputMax(), base.labelMin(), base.labelMax());
        return new TrainResult(trained, mse, executedEpochs, n);
    }
}