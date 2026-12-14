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
 * 字符级 + 全局特征提取（DGA 检测 1D-CNN 的输入编码）。
 *
 * <p><b>严格对齐训练端 {@code train_export.py:encode_domain}</b>，这是 Java/Python
 * 概率能对齐到 1e-4 的前提：</p>
 * <ul>
 *   <li>序列：域名转小写后左对齐取前 {@code L=128} 个字符，其余补 {@code id=0}（pad）；
 *       未知字符同样按 {@code id=0}；id 表预展开为 {@code int[128]} ASCII 查表，
 *       热路径不做 {@code Map<Character,Integer>} 装箱；</li>
 *   <li>长度特征：{@code n / 128.0}，其中 {@code n = domain.length()} 为<b>原始长度</b>
 *       （未截断；训练数据清洗后长度 4~100，故该值可能略大于 1，训练端亦如此，不做钳制）；</li>
 *   <li>数字占比：{@code digits / n}；特殊字符占比：{@code ('.' '_' '-') 计数 / n}；</li>
 *   <li>归一化香农熵：{@code H / log2(n)}，Java 无 {@code Math.log2}，一律用
 *       {@code Math.log(x) / Math.log(2)} 换算；{@code n<=1} 时熵记 0。</li>
 * </ul>
 *
 * <p><b>零分配</b>：仅使用调用方传入的 {@code outSequence} / {@code outGlobalFeatures}
 * 缓冲与 {@code ThreadLocal<int[256]>} 频次直方图，推理循环内不 {@code new} 任何对象。</p>
 */
public final class DomainFeatureExtractor {

    /** 全局特征维度。 */
    public static final int GLOBAL_DIM = CnnModel.GLOBAL_DIM;
    /** 频次直方图桶数（覆盖 0..255，ASCII 足够；更宽字符并入末桶）。 */
    private static final int HIST_SIZE = 256;

    /** 静态度量配置（由推理引擎构造时 install）。 */
    private static volatile int[] installedCharIdTable;
    private static volatile int installedMaxLen = CnnModel.MAX_LEN;

    /** 每线程复用的字符频次直方图，避免每次提取分配临时数组。 */
    private static final ThreadLocal<int[]> HIST = ThreadLocal.withInitial(() -> new int[HIST_SIZE]);

    private DomainFeatureExtractor() {
    }

    /**
     * 安装字符查表与序列长度，供 {@link #extract(String, float[], float[])} 便捷方法使用。
     * 由 {@link CnnInferenceEngine} 构造时调用（模型全局唯一）。
     *
     * @param charIdTable ASCII 码 -> id 的查表（非空）
     * @param maxLen      序列固定长度（须为正）
     */
    public static void install(int[] charIdTable, int maxLen) {
        if (charIdTable == null || charIdTable.length < CnnModel.CHAR_TABLE_SIZE) {
            throw new IllegalArgumentException("charIdTable 非法");
        }
        if (maxLen <= 0) {
            throw new IllegalArgumentException("maxLen 必须为正");
        }
        installedCharIdTable = charIdTable;
        installedMaxLen = maxLen;
    }

    /**
     * 使用已安装的字符表提取特征（题目约定的三参签名）。
     *
     * @param domain            输入域名（调用方保证非 null；内部按字符转小写，不分配 String）
     * @param outSequence       长度 ≥ {@code maxLen} 的序列缓冲，原地写入字符 id
     * @param outGlobalFeatures 长度 ≥ 4 的全局特征缓冲，原地写入 4 个归一化特征
     */
    public static void extract(String domain, float[] outSequence, float[] outGlobalFeatures) {
        int[] table = installedCharIdTable;
        if (table == null) {
            throw new IllegalStateException("DomainFeatureExtractor 尚未 install 字符表");
        }
        extract(domain, table, installedMaxLen, outSequence, outGlobalFeatures);
    }

    /**
     * 全参提取（推荐，显式传入模型字符表与长度，便于隔离测试）。
     *
     * @param domain            输入域名（非 null）
     * @param charIdTable       ASCII 码 -> id 的查表（非 null）
     * @param maxLen            序列固定长度
     * @param outSequence       长度 ≥ maxLen 的序列缓冲
     * @param outGlobalFeatures 长度 ≥ 4 的全局特征缓冲
     */
    public static void extract(String domain, int[] charIdTable, int maxLen,
                               float[] outSequence, float[] outGlobalFeatures) {
        if (domain == null || charIdTable == null || outSequence == null || outGlobalFeatures == null) {
            throw new IllegalArgumentException("特征提取参数不可为 null");
        }
        if (outSequence.length < maxLen) {
            throw new IllegalArgumentException("outSequence 长度不足: " + outSequence.length + " < " + maxLen);
        }
        if (outGlobalFeatures.length < GLOBAL_DIM) {
            throw new IllegalArgumentException("outGlobalFeatures 长度不足: " + outGlobalFeatures.length);
        }

        final int n = domain.length();
        final int limit = Math.min(n, maxLen);
        // 序列左对齐：前 limit 位写 id，其余补 0
        for (int i = 0; i < maxLen; i++) {
            outSequence[i] = 0.0f;
        }

        int[] hist = HIST.get();
        for (int i = 0; i < HIST_SIZE; i++) {
            hist[i] = 0;
        }

        int digits = 0;
        int specials = 0;
        for (int i = 0; i < n; i++) {
            char c = Character.toLowerCase(domain.charAt(i));
            if (i < limit) {
                outSequence[i] = lookup(c, charIdTable);
            }
            int bucket = c < HIST_SIZE ? c : HIST_SIZE - 1;
            hist[bucket]++;
            if (c >= '0' && c <= '9') {
                digits++;
            } else if (c == '.' || c == '_' || c == '-') {
                specials++;
            }
        }

        if (n == 0) {
            outGlobalFeatures[0] = 0.0f;
            outGlobalFeatures[1] = 0.0f;
            outGlobalFeatures[2] = 0.0f;
            outGlobalFeatures[3] = 0.0f;
            return;
        }

        outGlobalFeatures[0] = n / (float) maxLen;
        outGlobalFeatures[1] = digits / (float) n;
        outGlobalFeatures[2] = specials / (float) n;
        outGlobalFeatures[3] = entropyNorm(hist, n);
    }

    /** ASCII 查表：越界字符一律按 0（pad/未知）。 */
    private static float lookup(char c, int[] table) {
        return c < table.length ? table[c] : 0.0f;
    }

    /**
     * 归一化香农熵 {@code H / log2(n)}；{@code n<=1} 返回 0。
     * {@code Math.log(x)/Math.log(2)} 即 log2 换算（红线要求）。
     */
    private static float entropyNorm(int[] hist, int n) {
        if (n <= 1) {
            return 0.0f;
        }
        final double invLog2 = 1.0 / Math.log(2.0);
        double h = 0.0;
        for (int i = 0; i < HIST_SIZE; i++) {
            int count = hist[i];
            if (count == 0) {
                continue;
            }
            double p = (double) count / n;
            h -= p * (Math.log(p) * invLog2);
        }
        double maxH = Math.log(n) * invLog2;
        if (maxH <= 0.0) {
            return 0.0f;
        }
        double v = h / maxH;
        if (v < 0.0) {
            v = 0.0;
        } else if (v > 1.0) {
            v = 1.0;
        }
        return (float) v;
    }
}