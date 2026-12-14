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
 * DGA 检测 1D-CNN 的不可变权重持有者。
 *
 * <p>由 {@link CnnModelLoader} 从 {@code dga_cnn_model.json} 一次性构造并校验维度，
 * 之后在推理线程间共享只读引用，永不修改。网络结构固定为：</p>
 * <pre>
 *   input id[128] -> Embedding[128,16] -> transpose[16,128]
 *     -> Conv1d(16->32, k=3) -> ReLU -> GlobalMaxPool[32]
 *     -> concat(global[4]) -> Linear(36->1) -> Sigmoid
 * </pre>
 *
 * <p>权重形状（与 PyTorch state_dict 一致）：</p>
 * <ul>
 *   <li>{@code embeddingWeights[128][16]}：字符 id -> 16 维向量；id=0 为 pad/未知；</li>
 *   <li>{@code convWeights[32][16][3]}：PyTorch 布局 {@code [out, in, kernel]}；</li>
 *   <li>{@code convBias[32]}；</li>
 *   <li>{@code fcWeights[36]}（原 {@code [1,36]} 展平）；</li>
 *   <li>{@code fcBias}（原 {@code [1]} 取单值）。</li>
 * </ul>
 */
public final class CnnModel {

    /** 序列固定长度（域名左对齐，右侧补 id=0；超出截断）。 */
    public static final int MAX_LEN = 128;
    /** Embedding 词表大小。 */
    public static final int EMB_VOCAB = 128;
    /** 字符嵌入维度。 */
    public static final int EMB_DIM = 16;
    /** Conv1d 输出通道数。 */
    public static final int CONV_OUT = 32;
    /** 卷积核大小。 */
    public static final int CONV_KERNEL = 3;
    /** 全局特征维度。 */
    public static final int GLOBAL_DIM = 4;
    /** 全连接输入维度 = 池化 32 + 全局 4。 */
    public static final int FC_IN = CONV_OUT + GLOBAL_DIM;
    /** 卷积输出时间步长度 = 128 - 3 + 1 = 126。 */
    public static final int CONV_OUT_LEN = MAX_LEN - CONV_KERNEL + 1;

    /** 字符 id 查表上限：仅 ASCII 有效字符参与查表，超出者按 0（未知）处理。 */
    public static final int CHAR_TABLE_SIZE = 128;

    private final float[][] embeddingWeights;
    private final float[][][] convWeights;
    private final float[] convBias;
    private final float[] fcWeights;
    private final float fcBias;
    /** 预展开的字符 id 查表（下标=ASCII 码，值=id，默认 0）。避免热路径 Map 装箱分配。 */
    private final int[] charIdTable;
    private final int maxLen;

    /**
     * @param embeddingWeights {@code [EMB_VOCAB][EMB_DIM]}
     * @param convWeights      {@code [CONV_OUT][EMB_DIM][CONV_KERNEL]}
     * @param convBias         {@code [CONV_OUT]}
     * @param fcWeights        {@code [FC_IN]}
     * @param fcBias           标量偏置
     * @param charIdTable      长度 {@link #CHAR_TABLE_SIZE} 的查表
     * @param maxLen           序列固定长度（须等于 {@link #MAX_LEN}）
     */
    public CnnModel(float[][] embeddingWeights, float[][][] convWeights, float[] convBias,
                    float[] fcWeights, float fcBias, int[] charIdTable, int maxLen) {
        if (embeddingWeights == null || convWeights == null || convBias == null
                || fcWeights == null || charIdTable == null) {
            throw new IllegalArgumentException("模型权重数组不可为 null");
        }
        if (embeddingWeights.length != EMB_VOCAB) {
            throw new IllegalArgumentException("embeddingWeights 行数应为 " + EMB_VOCAB + "，实际 " + embeddingWeights.length);
        }
        for (int i = 0; i < EMB_VOCAB; i++) {
            if (embeddingWeights[i] == null || embeddingWeights[i].length != EMB_DIM) {
                throw new IllegalArgumentException("embeddingWeights[" + i + "] 长度应为 " + EMB_DIM);
            }
        }
        if (convWeights.length != CONV_OUT) {
            throw new IllegalArgumentException("convWeights 输出通道数应为 " + CONV_OUT + "，实际 " + convWeights.length);
        }
        for (int oc = 0; oc < CONV_OUT; oc++) {
            if (convWeights[oc] == null || convWeights[oc].length != EMB_DIM) {
                throw new IllegalArgumentException("convWeights[" + oc + "] 输入通道数应为 " + EMB_DIM);
            }
            for (int ic = 0; ic < EMB_DIM; ic++) {
                if (convWeights[oc][ic] == null || convWeights[oc][ic].length != CONV_KERNEL) {
                    throw new IllegalArgumentException("convWeights[" + oc + "][" + ic + "] 卷积核长度应为 " + CONV_KERNEL);
                }
            }
        }
        if (convBias.length != CONV_OUT) {
            throw new IllegalArgumentException("convBias 长度应为 " + CONV_OUT + "，实际 " + convBias.length);
        }
        if (fcWeights.length != FC_IN) {
            throw new IllegalArgumentException("fcWeights 长度应为 " + FC_IN + "，实际 " + fcWeights.length);
        }
        if (maxLen != MAX_LEN) {
            throw new IllegalArgumentException("maxLen 应为 " + MAX_LEN + "，实际 " + maxLen);
        }
        if (charIdTable.length < CHAR_TABLE_SIZE) {
            throw new IllegalArgumentException("charIdTable 长度须 >= " + CHAR_TABLE_SIZE);
        }
        this.embeddingWeights = embeddingWeights;
        this.convWeights = convWeights;
        this.convBias = convBias;
        this.fcWeights = fcWeights;
        this.fcBias = fcBias;
        this.charIdTable = charIdTable;
        this.maxLen = maxLen;
    }

    /** @return {@code [EMB_VOCAB][EMB_DIM]} 嵌入权重（只读）。 */
    public float[][] embeddingWeights() {
        return embeddingWeights;
    }

    /** @return {@code [CONV_OUT][EMB_DIM][CONV_KERNEL]} 卷积权重（只读）。 */
    public float[][][] convWeights() {
        return convWeights;
    }

    /** @return {@code [CONV_OUT]} 卷积偏置（只读）。 */
    public float[] convBias() {
        return convBias;
    }

    /** @return {@code [FC_IN]} 全连接权重（只读）。 */
    public float[] fcWeights() {
        return fcWeights;
    }

    /** @return 全连接标量偏置。 */
    public float fcBias() {
        return fcBias;
    }

    /** @return 预展开的字符 id 查表（下标=ASCII 码）。 */
    public int[] charIdTable() {
        return charIdTable;
    }

    /** @return 序列固定长度。 */
    public int maxLen() {
        return maxLen;
    }
}