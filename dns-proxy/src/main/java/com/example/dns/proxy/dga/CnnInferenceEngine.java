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

package com.example.dns.proxy.dga;

/**
 * DGA 检测 1D-CNN 零分配推理引擎。
 *
 * <p><b>前向数据流</b>（严格对应 {@code model_meta.txt} 的 Java 计算步骤）：</p>
 * <ol>
 *   <li>字符 id[128]（{@link DomainFeatureExtractor} 填充）；</li>
 *   <li>Embedding：{@code emb[i][d] = embeddingWeights[id[i]][d]}，得 128×16；</li>
 *   <li>Conv1d：{@code conv[o][t] = convBias[o] + Σ_ic Σ_k emb[t+k][ic]·convWeights[o][ic][k]}，
 *       输出 32×126，随后 ReLU；<b>权重布局为 PyTorch {@code [out,in,kernel]}，循环顺序必须
 *       {@code for(oc)->for(ic)->for(k)}，写反则全错</b>；</li>
 *   <li>Global Max Pooling：对每个输出通道在 126 个时间步取最大 → 32 维；</li>
 *   <li>拼接：32 维池化 + 4 维全局 = 36 维；</li>
 *   <li>全连接：{@code logit = fcBias + Σ fcWeights[j]·x[j]}；</li>
 *   <li>Sigmoid：{@code 1/(1+e^{-logit})}，对 logit 做 [-30,30] 钳制防 Math.exp 溢出。</li>
 * </ol>
 *
 * <p><b>零分配红线</b>：所有中间缓冲（序列、全局、嵌入、卷积输出、池化、FC 输入）都由
 * {@link ThreadLocal} 预分配，{@link #predict(String)} 循环内不 {@code new} 任何对象，
 * 不使用 Stream/Lambda/StringBuilder；仅原生 {@code for} 循环与 {@code float} 运算。</p>
 */
public final class CnnInferenceEngine {

    /** logit 钳制阈值：|logit|>30 时 sigmoid 已饱和到 float 精度极限。 */
    private static final float LOGIT_CLAMP = 30.0f;

    private static final ThreadLocal<Scratch> SCRATCH = ThreadLocal.withInitial(Scratch::new);

    private final CnnModel model;

    /**
     * @param model 已加载并校验的不可变模型（非 null）
     */
    public CnnInferenceEngine(CnnModel model) {
        if (model == null) {
            throw new IllegalArgumentException("model is required");
        }
        this.model = model;
        DomainFeatureExtractor.install(model.charIdTable(), model.maxLen());
    }

    /** @return 当前引擎使用的模型。 */
    public CnnModel model() {
        return model;
    }

    /**
     * 对单个域名计算恶意概率。
     *
     * @param domain 输入域名（非 null；内部按字符转小写，不分配 String）
     * @return 恶意概率 {@code [0.0, 1.0]}
     */
    public float predict(String domain) {
        if (domain == null) {
            throw new IllegalArgumentException("domain is required");
        }
        Scratch s = SCRATCH.get();

        DomainFeatureExtractor.extract(domain, model.charIdTable(), model.maxLen(),
                s.seqBuf, s.globalBuf);

        final int embDim = CnnModel.EMB_DIM;
        final int maxLen = CnnModel.MAX_LEN;
        final int convOut = CnnModel.CONV_OUT;
        final int outLen = CnnModel.CONV_OUT_LEN;

        float[][] embW = model.embeddingWeights();
        float[] emb = s.embBuf;
        for (int i = 0; i < maxLen; i++) {
            int id = (int) s.seqBuf[i];
            if (id < 0 || id >= CnnModel.EMB_VOCAB) {
                id = 0;
            }
            float[] row = embW[id];
            int base = i * embDim;
            for (int d = 0; d < embDim; d++) {
                emb[base + d] = row[d];
            }
        }

        float[][][] convW = model.convWeights();
        float[] convB = model.convBias();
        float[][] conv = s.convOutput;
        for (int oc = 0; oc < convOut; oc++) {
            float b = convB[oc];
            float[] crow = conv[oc];
            for (int t = 0; t < outLen; t++) {
                crow[t] = b;
            }
        }
        // 关键：for(oc) -> for(ic) -> for(k)，内层对 t 做滑窗累加
        for (int oc = 0; oc < convOut; oc++) {
            float[] crow = conv[oc];
            float[][] wOc = convW[oc];
            for (int ic = 0; ic < embDim; ic++) {
                float[] wOcIc = wOc[ic];
                for (int k = 0; k < CnnModel.CONV_KERNEL; k++) {
                    float w = wOcIc[k];
                    for (int t = 0; t < outLen; t++) {
                        crow[t] += emb[(t + k) * embDim + ic] * w;
                    }
                }
            }
        }

        float[] pooled = s.pooledOutput;
        for (int oc = 0; oc < convOut; oc++) {
            float[] crow = conv[oc];
            float max = Float.NEGATIVE_INFINITY;
            for (int t = 0; t < outLen; t++) {
                float v = crow[t];
                if (v < 0.0f) {
                    v = 0.0f;
                }
                if (v > max) {
                    max = v;
                }
            }
            pooled[oc] = max;
        }

        float[] fc = s.fcInput;
        for (int o = 0; o < convOut; o++) {
            fc[o] = pooled[o];
        }
        for (int j = 0; j < CnnModel.GLOBAL_DIM; j++) {
            fc[convOut + j] = s.globalBuf[j];
        }

        float[] fcW = model.fcWeights();
        float logit = model.fcBias();
        for (int j = 0; j < CnnModel.FC_IN; j++) {
            logit += fcW[j] * fc[j];
        }
        if (logit < -LOGIT_CLAMP) {
            logit = -LOGIT_CLAMP;
        } else if (logit > LOGIT_CLAMP) {
            logit = LOGIT_CLAMP;
        }
        return (float) (1.0 / (1.0 + Math.exp(-logit)));
    }

    /**
     * 每线程预分配的推理缓冲，一次分配终身复用。字段均为 {@code final} 引用、内容原地覆盖。
     */
    private static final class Scratch {
        /** 字符 id 序列，长度 128。 */
        final float[] seqBuf = new float[CnnModel.MAX_LEN];
        /** 4 维全局特征。 */
        final float[] globalBuf = new float[CnnModel.GLOBAL_DIM];
        /** 展平嵌入 [128][16] = 2048。 */
        final float[] embBuf = new float[CnnModel.MAX_LEN * CnnModel.EMB_DIM];
        /** 卷积输出 [32][126]。 */
        final float[][] convOutput = new float[CnnModel.CONV_OUT][CnnModel.CONV_OUT_LEN];
        /** 全局最大池化结果 [32]。 */
        final float[] pooledOutput = new float[CnnModel.CONV_OUT];
        /** 全连接输入 [36]（32 池化 + 4 全局）。 */
        final float[] fcInput = new float[CnnModel.FC_IN];
    }
}