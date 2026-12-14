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

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link DomainFeatureExtractor} 特征编码测试：序列左对齐截断/补齐、4 维全局特征数值、
 * 归一化香农熵的 log2 口径，以及全参重载与 install 便捷重载的一致性。
 */
public class DomainFeatureExtractorTest {

    private static CnnModel model;

    @BeforeAll
    static void loadModel() throws IOException {
        Assumptions.assumeTrue(TestModels.isAvailable(),
                "jar 不再内置真权重：需 -Dyian.test.modelDir 或 DeepLearning/Out-Data");
        model = TestModels.loadReal();
    }

    private static float[] sequenceOf(String domain) {
        float[] seq = new float[model.maxLen()];
        float[] global = new float[CnnModel.GLOBAL_DIM];
        DomainFeatureExtractor.extract(domain, model.charIdTable(), model.maxLen(), seq, global);
        return seq;
    }

    private static float[] globalOf(String domain) {
        float[] seq = new float[model.maxLen()];
        float[] global = new float[CnnModel.GLOBAL_DIM];
        DomainFeatureExtractor.extract(domain, model.charIdTable(), model.maxLen(), seq, global);
        return global;
    }

    // 测试场景：字符 id 左对齐写入，不足右侧补 0，超长按 128 截断，未知字符按 0
    @Test
    void sequenceIsLeftAlignedPaddedAndTruncated() {
        float[] seq = sequenceOf("az09.-_");
        assertEquals(128, seq.length, "序列长度必须固定为 128");
        assertEquals(1.0f, seq[0], 0.0f, "'a' -> 1");
        assertEquals(26.0f, seq[1], 0.0f, "'z' -> 26");
        assertEquals(27.0f, seq[2], 0.0f, "'0' -> 27");
        assertEquals(36.0f, seq[3], 0.0f, "'9' -> 36");
        assertEquals(39.0f, seq[4], 0.0f, "'.' -> 39");
        assertEquals(37.0f, seq[5], 0.0f, "'-' -> 37");
        assertEquals(38.0f, seq[6], 0.0f, "'_' -> 38");
        for (int i = 7; i < 128; i++) {
            assertEquals(0.0f, seq[i], 0.0f, "超出实际长度的第 " + i + " 位必须补 0");
        }

        // 150 字符超长输入（>128 才触发截断）：前 128 位全部为 'a' 的 id，不允许越界或残留
        StringBuilder longDomain = new StringBuilder();
        for (int i = 0; i < 150; i++) {
            longDomain.append('a');
        }
        float[] truncated = sequenceOf(longDomain.toString());
        for (int i = 0; i < 128; i++) {
            assertEquals(1.0f, truncated[i], 0.0f, "截断序列第 " + i + " 位应为 'a' 的 id");
        }
    }

    // 测试场景：大写按字符转小写后查表，非字典字符与非 ASCII 字符一律映射为 0
    @Test
    void sequenceLowercasesAndTreatsUnknownCharactersAsPad() {
        float[] lower = sequenceOf("www.baidu.com");
        float[] upper = sequenceOf("WWW.BAIDU.COM");
        for (int i = 0; i < 13; i++) {
            assertEquals(lower[i], upper[i], 0.0f, "大写域名第 " + i + " 位应等价于小写");
        }
        assertEquals(0.0f, upper[13], 0.0f, "大写域名补齐位应为 0");

        float[] mixed = sequenceOf("a\u4e2d)z");
        assertEquals(1.0f, mixed[0], 0.0f, "'a' -> 1");
        assertEquals(0.0f, mixed[1], 0.0f, "非 ASCII 字符超出 ASCII 查表范围，应为 0");
        assertEquals(0.0f, mixed[2], 0.0f, "')' 未映射，应为 0");
        assertEquals(26.0f, mixed[3], 0.0f, "'z' -> 26");
    }

    // 测试场景："www.baidu.com"（n=13）的 4 维全局特征：长度比、数字占比、特殊字符占比、熵区间
    @Test
    void globalFeaturesForWwwBaiduComMatchHandComputedValues() {
        float[] global = globalOf("www.baidu.com");
        assertEquals(13.0f / 128.0f, global[0], 1e-6f, "长度特征应为原始长度 13 / 128");
        assertEquals(0.0f, global[1], 1e-6f, "域名不含数字，数字占比应为 0");
        assertEquals(2.0f / 13.0f, global[2], 1e-6f, "两个 '.' -> 特殊字符占比 2/13");
        assertTrue(global[3] >= 0.0f && global[3] <= 1.0f, "归一化熵必须落在 [0,1]: " + global[3]);
        assertEquals(referenceNormalizedEntropy("www.baidu.com"), global[3], 1e-5f,
                "熵应与 log2(n) 归一化参考实现一致");
    }

    // 测试场景：空串全局特征全 0；单字符长度特征为 1/128 且熵为 0（n<=1 无分布可算）
    @Test
    void emptyAndSingleCharacterDomainHaveZeroEntropy() {
        float[] emptyGlobal = globalOf("");
        for (int i = 0; i < CnnModel.GLOBAL_DIM; i++) {
            assertEquals(0.0f, emptyGlobal[i], 0.0f, "空串全局特征第 " + i + " 位必须为 0");
        }
        float[] emptySeq = sequenceOf("");
        for (int i = 0; i < 128; i++) {
            assertEquals(0.0f, emptySeq[i], 0.0f, "空串序列必须全 0");
        }

        float[] singleGlobal = globalOf("a");
        assertEquals(1.0f / 128.0f, singleGlobal[0], 1e-6f);
        assertEquals(0.0f, singleGlobal[3], 0.0f, "n<=1 时熵必须为 0");
    }

    // 测试场景：log2 口径——字符分布可精确手算的字符串，归一化熵必须等于手算值
    @Test
    void entropyMatchesHandComputedLog2Values() {
        assertEquals(1.0f, globalOf("ab")[3], 1e-5f, "两种字符各 1 个：H=1 bit，log2(2)=1");
        assertEquals(0.5f, globalOf("aabb")[3], 1e-5f, "两种字符各 2 个：H=1 bit，log2(4)=2");
        assertEquals(0.75f, globalOf("aabc")[3], 1e-5f, "分布 2/1/1：H=1.5 bit，log2(4)=2");
        float expected = (float) (1.0 / (Math.log(6.0) / Math.log(2.0)));
        assertEquals(expected, globalOf("aaabbb")[3], 1e-5f, "分布 3/3：H=1 bit，log2(6) 归一化");
        for (String domain : new String[]{"ab", "aabb", "aabc", "aaabbb", "abcdefg", "a2b3c4d5"}) {
            float entropy = globalOf(domain)[3];
            assertTrue(entropy >= 0.0f && entropy <= 1.0f, "熵越界: " + domain + " -> " + entropy);
        }
    }

    // 测试场景：null 参数与容量不足的输出缓冲必须抛 IllegalArgumentException，避免静默越界
    @Test
    void nullOrTooSmallBuffersAreRejected() {
        float[] seq = new float[model.maxLen()];
        float[] global = new float[CnnModel.GLOBAL_DIM];
        assertThrows(IllegalArgumentException.class,
                () -> DomainFeatureExtractor.extract(null, model.charIdTable(), model.maxLen(), seq, global));
        assertThrows(IllegalArgumentException.class,
                () -> DomainFeatureExtractor.extract("a.com", null, model.maxLen(), seq, global));
        assertThrows(IllegalArgumentException.class,
                () -> DomainFeatureExtractor.extract("a.com", model.charIdTable(), model.maxLen(), null, global));
        assertThrows(IllegalArgumentException.class,
                () -> DomainFeatureExtractor.extract("a.com", model.charIdTable(), model.maxLen(),
                        new float[model.maxLen() - 1], global));
        assertThrows(IllegalArgumentException.class,
                () -> DomainFeatureExtractor.extract("a.com", model.charIdTable(), model.maxLen(),
                        seq, new float[CnnModel.GLOBAL_DIM - 1]));
    }

    // 测试场景：三参便捷重载在 install 后与全参重载结果完全一致；install 非法参数被拒绝
    @Test
    void convenienceOverloadMatchesFullSignatureAfterInstall() {
        DomainFeatureExtractor.install(model.charIdTable(), model.maxLen());
        float[] seq = new float[model.maxLen()];
        float[] global = new float[CnnModel.GLOBAL_DIM];
        DomainFeatureExtractor.extract("api.github.com", seq, global);

        float[] expectedSeq = new float[model.maxLen()];
        float[] expectedGlobal = new float[CnnModel.GLOBAL_DIM];
        DomainFeatureExtractor.extract("api.github.com", model.charIdTable(), model.maxLen(),
                expectedSeq, expectedGlobal);
        assertArrayEquals(expectedSeq, seq, 0.0f, "便捷重载序列必须与全参一致");
        assertArrayEquals(expectedGlobal, global, 0.0f, "便捷重载全局特征必须与全参一致");

        assertThrows(IllegalArgumentException.class, () -> DomainFeatureExtractor.install(null, 128));
        assertThrows(IllegalArgumentException.class,
                () -> DomainFeatureExtractor.install(model.charIdTable(), 0));
    }

    /** 独立参考实现：按字符频次直方图计算 H/log2(n)，用于交叉校验被测实现的 log2 口径。 */
    private static float referenceNormalizedEntropy(String domain) {
        int n = domain.length();
        if (n <= 1) {
            return 0.0f;
        }
        int[] counts = new int[256];
        for (int i = 0; i < n; i++) {
            char c = Character.toLowerCase(domain.charAt(i));
            counts[c < 256 ? c : 255]++;
        }
        double h = 0.0;
        for (int count : counts) {
            if (count == 0) {
                continue;
            }
            double p = (double) count / n;
            h -= p * (Math.log(p) / Math.log(2.0));
        }
        return (float) (h / (Math.log(n) / Math.log(2.0)));
    }
}