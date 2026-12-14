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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link CnnModelLoader} 默认资源装载测试：权重形状、字符 id 查表与网络结构常量。
 */
public class CnnModelLoaderTest {

    /**
     * 真权重用例按需装载：fixture 缺失或与当前 {@link CnnModel#MAX_LEN} 不兼容时
     * 仅中止该用例（Assumption），不拖累纯合成 JSON 的用例（128 常量自洽、
     * 无 arch 回落、meta L= 解析、非法 JSON 拒绝等）。
     */
    private static CnnModel requireModel() throws IOException {
        Assumptions.assumeTrue(TestModels.isAvailable(),
                "jar 不再内置真权重：需 -Dyian.test.modelDir 或 DeepLearning/Test-Fixtures");
        return TestModels.loadReal();
    }

    // 测试场景：默认资源可装载，且 embedding / conv / fc 权重维度与固定网络结构一致
    @Test
    void loadDefaultBuildsWeightsWithExpectedShapes() throws IOException {
        CnnModel model = requireModel();
        float[][] embedding = model.embeddingWeights();
        assertEquals(CnnModel.EMB_VOCAB, embedding.length, "embedding 行数应为词表大小 128");
        for (int id = 0; id < CnnModel.EMB_VOCAB; id++) {
            assertEquals(CnnModel.EMB_DIM, embedding[id].length, "embedding[" + id + "] 维度应为 16");
        }
        // id=0 为 pad/未知字符向量，训练导出为全 0；id=1（'a'）为学习得到的非零向量
        for (int d = 0; d < CnnModel.EMB_DIM; d++) {
            assertEquals(0.0f, embedding[0][d], 0.0f, "pad 向量 embedding[0] 应全 0");
        }
        assertTrue(embedding[1][0] != 0.0f, "字符 'a' 的嵌入向量不应为全 0");

        float[][][] conv = model.convWeights();
        assertEquals(CnnModel.CONV_OUT, conv.length, "convWeights 输出通道数应为 32");
        for (int oc = 0; oc < CnnModel.CONV_OUT; oc++) {
            assertEquals(CnnModel.EMB_DIM, conv[oc].length, "convWeights[" + oc + "] 输入通道数应为 16");
            for (int ic = 0; ic < CnnModel.EMB_DIM; ic++) {
                assertEquals(CnnModel.CONV_KERNEL, conv[oc][ic].length,
                        "convWeights[" + oc + "][" + ic + "] 卷积核长度应为 3");
            }
        }

        assertEquals(CnnModel.CONV_OUT, model.convBias().length, "convBias 长度应为 32");
        assertEquals(36, model.fcWeights().length, "全连接权重长度必须为池化 32 + 全局 4 = 36");
        assertEquals(CnnModel.MAX_LEN, model.maxLen(), "序列固定长度应为 128");
        assertTrue(Float.isFinite(model.fcBias()), "fcBias 必须是有限数值");
        assertTrue(model.fcBias() != 0.0f, "fcBias 不应为训练默认值 0");

    }

    // 测试场景：字符 id 查表严格符合训练字典（a-z=1..26、0-9=27..36、-/_/.=37/38/39，未知=0）
    @Test
    void charIdTableMapsSupportedAlphabetAndDefaultsUnknownToZero() throws IOException {
        CnnModel model = requireModel();
        int[] table = model.charIdTable();
        assertEquals(CnnModel.CHAR_TABLE_SIZE, table.length, "ASCII 查表长度应为 128");

        assertEquals(1, table['a']);
        assertEquals(26, table['z']);
        assertEquals(27, table['0']);
        assertEquals(36, table['9']);
        assertEquals(37, table['-']);
        assertEquals(38, table['_']);
        assertEquals(39, table['.']);

        for (int c = 'a'; c <= 'z'; c++) {
            assertEquals(c - 'a' + 1, table[c], "小写字母 '" + (char) c + "' 的 id 错误");
        }
        for (int c = '0'; c <= '9'; c++) {
            assertEquals(c - '0' + 27, table[c], "数字 '" + (char) c + "' 的 id 错误");
        }

        // 字典只包含小写字母，其余 ASCII（含大写、标点、空格）与 pad 一律为 0
        assertEquals(0, table['A'], "大写 'A' 未映射应为 0");
        assertEquals(0, table[')'], "右括号未映射应为 0");
        assertEquals(0, table[' '], "空格未映射应为 0");
        assertEquals(0, table[0], "pad 字符 id 应为 0");
    }

    // 测试场景：网络结构常量与权重布局约定自洽（128 字符 -> 126 时间步 -> 32 池化 + 4 全局）
    @Test
    void networkShapeConstantsAreConsistent() {
        assertEquals(128, CnnModel.MAX_LEN);
        assertEquals(128, CnnModel.EMB_VOCAB);
        assertEquals(16, CnnModel.EMB_DIM);
        assertEquals(32, CnnModel.CONV_OUT);
        assertEquals(3, CnnModel.CONV_KERNEL);
        assertEquals(4, CnnModel.GLOBAL_DIM);
        assertEquals(36, CnnModel.FC_IN);
        assertEquals(126, CnnModel.CONV_OUT_LEN);
        assertEquals(CnnModel.MAX_LEN - CnnModel.CONV_KERNEL + 1, CnnModel.CONV_OUT_LEN);
        assertEquals(CnnModel.CONV_OUT + CnnModel.GLOBAL_DIM, CnnModel.FC_IN);
    }

    // 测试场景：仅从 JSON 输入流加载（无 meta）时，char_to_id、arch.max_len 与权重形状全部取自 JSON，
    // 同时覆盖转义字符表键、true/false/null 字面量、空对象/空数组与负数/科学计数法
    @Test
    void loadFromJsonStreamUsesJsonCharTableAndShapes() throws IOException {
        String charToId = "{\"\":1,\"a\":1,\"z\":26,\"0\":27,\"9\":36,\"-\":37,\"_\":38,\".\":39,"
                + "\"\\n\":11,\"\\t\":12,\"\\r\":13,\"\\b\":14,\"\\f\":15,"
                + "\"\\\"\":16,\"\\\\\":17,\"\\/\":18,\"\\q\":19,\"中\":40}";
        String extra = ",\"flag\":true,\"off\":false,\"none\":null,\"emptyObj\":{},\"emptyArr\":[],"
                + "\"neg\":-1.5,\"sci\":1.0e-3";
        String json = minimalModelJson(charToId, CnnModel.MAX_LEN, extra);

        CnnModel loaded = loadJson(json);

        assertEquals(CnnModel.EMB_VOCAB, loaded.embeddingWeights().length);
        assertEquals(CnnModel.EMB_DIM, loaded.embeddingWeights()[0].length);
        assertEquals(CnnModel.CONV_OUT, loaded.convWeights().length);
        assertEquals(CnnModel.CONV_OUT, loaded.convBias().length);
        assertEquals(CnnModel.FC_IN, loaded.fcWeights().length);
        assertEquals(0.0f, loaded.fcBias(), 0.0f);
        assertEquals(CnnModel.MAX_LEN, loaded.maxLen());

        int[] table = loaded.charIdTable();
        assertEquals(1, table['a']);
        assertEquals(26, table['z']);
        assertEquals(27, table['0']);
        assertEquals(36, table['9']);
        assertEquals(37, table['-']);
        assertEquals(38, table['_']);
        assertEquals(39, table['.']);
        assertEquals(11, table['\n'], "JSON 转义 \\n 应按实际换行符落表");
        assertEquals(12, table['\t']);
        assertEquals(13, table['\r']);
        assertEquals(14, table['\b']);
        assertEquals(15, table['\f']);
        assertEquals(16, table['"']);
        assertEquals(17, table['\\']);
        assertEquals(18, table['/']);
        assertEquals(19, table['q'], "未知转义 \\q 只保留 'q' 字符，并按该键授予 id");
        for (int c = 0; c < CnnModel.CHAR_TABLE_SIZE; c++) {
            assertTrue(table[c] != 40, "非 ASCII 键 '中' 必须被忽略，不得写入 ASCII 查表");
        }
    }

    // 测试场景：JSON 未提供 arch 时固定长度回落到默认 128，模型仍可正常装载
    @Test
    void loadFromJsonWithoutArchDefaultsTo128() throws IOException {
        CnnModel loaded = loadJson(minimalModelJson("{\"a\":1}", 0, ""));
        assertEquals(CnnModel.MAX_LEN, loaded.maxLen());
        assertEquals(1, loaded.charIdTable()['a']);
    }

    // 测试场景：meta 提供字符字典与固定长度时整体覆盖 JSON 字典（含双引号形式与无法解析的行）
    @Test
    void loadWithMetaOverridesJsonDictionaryAndLength() throws IOException {
        String json = minimalModelJson("{\"a\":1,\"b\":2}", CnnModel.MAX_LEN, "");
        String meta = "header\n"
                + " -> 'a'\n"
                + "1 -> 'a'\n"
                + "2 -> \"b\"\n"
                + "3 -> 'c'\n"
                + "4 -> ''\n"
                + "abc -> 'd'\n"
                + "固定长度 L = 128\n"
                + "固定长度 L = abc\n";
        CnnModel loaded;
        try (InputStream modelIn = new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8));
             InputStream metaIn = new ByteArrayInputStream(meta.getBytes(StandardCharsets.UTF_8))) {
            loaded = CnnModelLoader.loadWithMeta(modelIn, metaIn);
        }
        assertEquals(1, loaded.charIdTable()['a'], "meta 的 id -> 'c' 必须覆盖 JSON char_to_id");
        assertEquals(2, loaded.charIdTable()['b'], "meta 支持双引号形式的字符字面量");
        assertEquals(3, loaded.charIdTable()['c']);
        assertEquals(0, loaded.charIdTable()['d'], "左侧非数字的 meta 行必须被忽略");
        assertEquals(CnnModel.MAX_LEN, loaded.maxLen());
    }

    // 测试场景：meta 全部行不可解析时不覆盖 JSON 字典，长度保持 JSON 的默认值
    @Test
    void metaWithUnparsableLinesFallsBackToJsonDictionary() throws IOException {
        String json = minimalModelJson("{\"a\":1,\"b\":2}", 0, "");
        String meta = "abc -> 'z'\n1 -> ''\n固定长度 L = abc\nL =\n";
        CnnModel loaded;
        try (InputStream modelIn = new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8));
             InputStream metaIn = new ByteArrayInputStream(meta.getBytes(StandardCharsets.UTF_8))) {
            loaded = CnnModelLoader.loadWithMeta(modelIn, metaIn);
        }
        assertEquals(1, loaded.charIdTable()['a']);
        assertEquals(2, loaded.charIdTable()['b']);
        assertEquals(CnnModel.MAX_LEN, loaded.maxLen());
    }

    // 测试场景：文件系统路径装载支持可选 meta（null 时等价于仅 JSON）
    @Test
    void loadFromPathSupportsOptionalMeta(@TempDir Path dir) throws IOException {
        Path modelPath = dir.resolve("dga_cnn_model.json");
        Files.writeString(modelPath, minimalModelJson("{\"a\":1}", CnnModel.MAX_LEN, ""),
                StandardCharsets.UTF_8);

        CnnModel fromPath = CnnModelLoader.load(modelPath);
        assertEquals(1, fromPath.charIdTable()['a']);
        assertEquals(CnnModel.MAX_LEN, fromPath.maxLen());

        CnnModel withNullMeta = CnnModelLoader.load(modelPath, null);
        assertEquals(1, withNullMeta.charIdTable()['a']);
    }

    // 测试场景：非法 JSON（语法错误、维度不符、非数字元素、尾部垃圾）统一以 IOException 失败，
    // 不得抛出空指针/数组越界等未受控异常
    @Test
    void malformedJsonIsRejectedWithIOException() {
        assertThrows(IOException.class, () -> CnnModelLoader.loadWithMeta(null, null),
                "模型输入流为 null 必须抛 IOException");
        assertThrows(IOException.class, () -> loadJson(""), "空 JSON 文本必须拒绝");
        assertThrows(IOException.class, () -> loadJson("[]"), "根节点必须是对象");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":1}"), "char_to_id 必须是对象");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":{\"a\":\"x\"}}"),
                "char_to_id 的值必须是数字");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":{\"a\":1},\"embedding\":[]}"),
                "embedding 长度不符必须拒绝");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":{\"a\":1}}"),
                "embedding 缺失（非数组）必须拒绝");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":{\"a\":1},\"embedding\":"
                + numbers(CnnModel.EMB_VOCAB * CnnModel.EMB_DIM, "true") + "}"),
                "embedding 元素必须是数字");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":{\"a\":@}}"),
                "非法字符必须拒绝");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":{\"a\":1}"),
                "对象未闭合必须拒绝");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":{\"a\":1}}trailing"),
                "尾部多余内容必须拒绝");
        assertThrows(IOException.class, () -> loadJson("{1:2}"), "对象键必须是字符串");
        assertThrows(IOException.class, () -> loadJson("{\"a\" 1}"), "对象缺少 ':' 必须拒绝");
        assertThrows(IOException.class, () -> loadJson("{\"a\":1 \"b\":2}"),
                "对象非法结尾字符必须拒绝");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":[1 2]}"),
                "数组非法结尾字符必须拒绝");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":{\"a\":1.2.3}}"),
                "非法数字必须拒绝");
        assertThrows(IOException.class, () -> loadJson("{\"char_to_id\":{\"a\":1},\"x\":\"abc"),
                "字符串未闭合必须拒绝");
    }

    private static CnnModel loadJson(String json) throws IOException {
        try (InputStream in = new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8))) {
            return CnnModelLoader.load(in);
        }
    }

    /**
     * 构造最小合法模型 JSON；{@code maxLen<=0} 时省略 {@code arch} 字段，
     * {@code extraFields} 以逗号开头的额外字段原样插入。
     */
    private static String minimalModelJson(String charToId, int maxLen, String extraFields) {
        StringBuilder sb = new StringBuilder(32 * 1024);
        sb.append('{');
        sb.append("\"format\":\"yiandns-dga-cnn-v1\",");
        if (maxLen > 0) {
            sb.append("\"arch\":{\"max_len\":").append(maxLen).append("},");
        }
        sb.append("\"char_to_id\":").append(charToId).append(',');
        sb.append("\"embedding\":").append(numbers(CnnModel.EMB_VOCAB * CnnModel.EMB_DIM, "0.0")).append(',');
        sb.append("\"conv1_weight\":")
                .append(numbers(CnnModel.CONV_OUT * CnnModel.EMB_DIM * CnnModel.CONV_KERNEL, "0.0")).append(',');
        sb.append("\"conv1_bias\":").append(numbers(CnnModel.CONV_OUT, "0.0")).append(',');
        sb.append("\"fc_weight\":").append(numbers(CnnModel.FC_IN, "0.0")).append(',');
        sb.append("\"fc_bias\":[0]");
        sb.append(extraFields);
        sb.append('}');
        return sb.toString();
    }

    private static String numbers(int count, String value) {
        StringBuilder sb = new StringBuilder(count * 4 + 2);
        sb.append('[');
        for (int i = 0; i < count; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(value);
        }
        return sb.append(']').toString();
    }
}