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

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * {@link CnnModel} 不可变权重持有者测试：构造期维度校验与访问器引用透传。
 */
public class CnnModelTest {

    private static float[][] validEmbedding() {
        return new float[CnnModel.EMB_VOCAB][CnnModel.EMB_DIM];
    }

    private static float[][][] validConv() {
        return new float[CnnModel.CONV_OUT][CnnModel.EMB_DIM][CnnModel.CONV_KERNEL];
    }

    private static int[] validTable() {
        return new int[CnnModel.CHAR_TABLE_SIZE];
    }

    private static CnnModel validModel() {
        return new CnnModel(validEmbedding(), validConv(), new float[CnnModel.CONV_OUT],
                new float[CnnModel.FC_IN], 0.5f, validTable(), CnnModel.MAX_LEN);
    }

    // 测试场景：合法维度的模型构造成功，各访问器返回构造时传入的同一数组引用与标量值
    @Test
    void validModelExposesInjectedWeights() {
        float[][] embedding = validEmbedding();
        float[][][] conv = validConv();
        float[] convBias = new float[CnnModel.CONV_OUT];
        float[] fcWeights = new float[CnnModel.FC_IN];
        int[] table = validTable();
        CnnModel model = new CnnModel(embedding, conv, convBias, fcWeights, 0.25f,
                table, CnnModel.MAX_LEN);

        assertSame(embedding, model.embeddingWeights());
        assertSame(conv, model.convWeights());
        assertSame(convBias, model.convBias());
        assertSame(fcWeights, model.fcWeights());
        assertSame(table, model.charIdTable());
        assertEquals(0.25f, model.fcBias(), 0.0f);
        assertEquals(CnnModel.MAX_LEN, model.maxLen());
    }

    // 测试场景：任一权重数组为 null 时构造必须拒绝，避免运行期 NPE
    @Test
    void nullWeightsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(null, validConv(),
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f, validTable(), 128));
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), null,
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f, validTable(), 128));
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), validConv(),
                null, new float[CnnModel.FC_IN], 0f, validTable(), 128));
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), validConv(),
                new float[CnnModel.CONV_OUT], null, 0f, validTable(), 128));
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), validConv(),
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f, null, 64));
    }

    // 测试场景：Embedding 形状必须为 [128][16]，行数/列数/空行都会被拒绝
    @Test
    void embeddingShapeViolationsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(
                new float[CnnModel.EMB_VOCAB - 1][CnnModel.EMB_DIM], validConv(),
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f, validTable(), 128));

        float[][] wrongCols = validEmbedding();
        wrongCols[0] = new float[CnnModel.EMB_DIM - 1];
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(
                wrongCols, validConv(), new float[CnnModel.CONV_OUT],
                new float[CnnModel.FC_IN], 0f, validTable(), 128));

        float[][] nullRow = validEmbedding();
        nullRow[0] = null;
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(
                nullRow, validConv(), new float[CnnModel.CONV_OUT],
                new float[CnnModel.FC_IN], 0f, validTable(), 128));
    }

    // 测试场景：Conv1d 权重必须为 [32][16][3]，任一维度错位或空数组都会被拒绝
    @Test
    void convShapeViolationsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(),
                new float[CnnModel.CONV_OUT - 1][CnnModel.EMB_DIM][CnnModel.CONV_KERNEL],
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f, validTable(), 128));

        float[][][] wrongIn = validConv();
        wrongIn[0] = new float[CnnModel.EMB_DIM - 1][CnnModel.CONV_KERNEL];
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), wrongIn,
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f, validTable(), 128));

        float[][][] wrongKernel = validConv();
        wrongKernel[0][0] = new float[CnnModel.CONV_KERNEL - 1];
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), wrongKernel,
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f, validTable(), 128));

        float[][][] nullOut = validConv();
        nullOut[0] = null;
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), nullOut,
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f, validTable(), 128));

        float[][][] nullIn = validConv();
        nullIn[0][0] = null;
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), nullIn,
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f, validTable(), 128));
    }

    // 测试场景：convBias 必须为 32 维、fcWeights 必须为 36 维，长度不符即拒绝
    @Test
    void vectorLengthViolationsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), validConv(),
                new float[CnnModel.CONV_OUT - 1], new float[CnnModel.FC_IN], 0f, validTable(), 128));
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), validConv(),
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN - 1], 0f, validTable(), 128));
    }

    // 测试场景：maxLen 必须严格等于 128；charIdTable 长度不得小于 128
    @Test
    void maxLenAndCharTableViolationsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), validConv(),
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f, validTable(), 127));
        assertThrows(IllegalArgumentException.class, () -> new CnnModel(validEmbedding(), validConv(),
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f,
                new int[CnnModel.CHAR_TABLE_SIZE - 1], 128));

        // 边界：查表长度 >= 128 均合法
        CnnModel longerTable = new CnnModel(validEmbedding(), validConv(),
                new float[CnnModel.CONV_OUT], new float[CnnModel.FC_IN], 0f,
                new int[CnnModel.CHAR_TABLE_SIZE + 8], 128);
        assertEquals(CnnModel.MAX_LEN, longerTable.maxLen());
        assertEquals(CnnModel.CHAR_TABLE_SIZE + 8, longerTable.charIdTable().length);
    }

    // 测试场景：合法模型的最小可构造形态（全零权重）不得被误判为非法
    @Test
    void minimalValidModelCanBeConstructed() {
        CnnModel model = validModel();
        assertEquals(0.5f, model.fcBias(), 0.0f);
        assertEquals(CnnModel.EMB_VOCAB, model.embeddingWeights().length);
        assertEquals(CnnModel.CONV_OUT, model.convBias().length);
    }
}