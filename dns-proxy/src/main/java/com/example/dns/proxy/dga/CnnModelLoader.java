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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 从 {@code dga_cnn_model.json} 加载 1D-CNN 权重到原生数组，100% 纯 JDK、零第三方依赖。
 *
 * <p>内置一个面向固定 schema 的最小递归下降 JSON 解析器（对象/数组/数字/字符串/布尔/null），
 * 只在启动装载期执行，允许临时对象分配；DNS 查询热路径完全不经过本类。</p>
 *
 * <p>权重布局：JSON 中为 PyTorch state_dict 展平后的一维数组（已 round 到 4 位小数），
 * 本加载器按 {@code shapes} 负责 reshape：embedding 展平 2048 → {@code [128][16]}，
 * conv1_weight 展平 1536 → {@code [32][16][3]}，conv1_bias → {@code [32]}，
 * fc_weight 展平 36 → {@code [36]}，fc_bias → 标量。</p>
 *
 * <p><b>字符字典来源</b>：JSON 自带 {@code char_to_id}（char -> id）；同时支持从
 * {@code model_meta.txt} 解析 {@code id -> 'c'} 的字符字典与固定长度 L 覆盖。
 * 无论来源如何，最终都预展开成 {@code int[128]} 的 ASCII 查表，供热路径零装箱访问。</p>
 */
public final class CnnModelLoader {

    private CnnModelLoader() {
    }

    /**
     * 仅从模型 JSON 输入流加载（char_to_id 取自 JSON，长度取自 arch）。
     *
     * @param modelJson 模型 JSON 输入流（调用方负责关闭）
     * @return 通过维度校验的不可变模型
     * @throws IOException 读取或解析失败
     */
    public static CnnModel load(InputStream modelJson) throws IOException {
        return loadWithMeta(modelJson, null);
    }

    /**
     * 从模型 JSON 与可选 model_meta.txt 输入流加载；meta 非空时其字符字典与固定长度 L
     * 覆盖 JSON 内的对应字段（用于与训练导出元信息严格对齐）。
     *
     * @param modelJson 模型 JSON 输入流（调用方负责关闭，不能为 null）
     * @param metaTxt   model_meta.txt 输入流（可为 null；调用方负责关闭）
     * @return 通过维度校验的不可变模型
     * @throws IOException 读取或解析失败
     */
    public static CnnModel loadWithMeta(InputStream modelJson, InputStream metaTxt) throws IOException {
        if (modelJson == null) {
            throw new IOException("模型 JSON 输入流不可为 null");
        }
        String text = new String(readAll(modelJson), StandardCharsets.UTF_8);
        JsonReader reader = new JsonReader(text);
        Object root = reader.readValue();
        reader.expectEnd();
        if (!(root instanceof Map)) {
            throw new IOException("模型 JSON 根节点必须是对象");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) root;

        int maxLen = CnnModel.MAX_LEN;
        Object archNode = obj.get("arch");
        if (archNode instanceof Map) {
            Object v = ((Map<?, ?>) archNode).get("max_len");
            if (v instanceof Double) {
                maxLen = (int) Math.round((Double) v);
            }
        }

        int[] charIdTable = buildCharIdTableFromJson(obj.get("char_to_id"));
        if (metaTxt != null) {
            MetaInfo meta = parseMeta(metaTxt);
            if (meta.charIdTable != null) {
                charIdTable = meta.charIdTable;
            }
            if (meta.maxLen > 0) {
                maxLen = meta.maxLen;
            }
        }

        float[][] embedding = reshape2(obj.get("embedding"),
                CnnModel.EMB_VOCAB, CnnModel.EMB_DIM, "embedding");
        float[][][] convWeights = reshape3(obj.get("conv1_weight"),
                CnnModel.CONV_OUT, CnnModel.EMB_DIM, CnnModel.CONV_KERNEL, "conv1_weight");
        float[] convBias = readVector(obj.get("conv1_bias"), CnnModel.CONV_OUT, "conv1_bias");
        float[] fcWeights = readVector(obj.get("fc_weight"), CnnModel.FC_IN, "fc_weight");
        float[] fcBiasArr = readVector(obj.get("fc_bias"), 1, "fc_bias");

        return new CnnModel(embedding, convWeights, convBias, fcWeights, fcBiasArr[0],
                charIdTable, maxLen);
    }

    /**
     * 从文件系统路径加载（测试/离线校验用）。
     *
     * @param modelPath 模型 JSON 路径
     * @return 模型
     * @throws IOException 读取或解析失败
     */
    public static CnnModel load(Path modelPath) throws IOException {
        return load(modelPath, null);
    }

    /**
     * 从文件系统路径加载模型 JSON 与可选 model_meta.txt。
     *
     * @param modelPath 模型 JSON 路径（非空）
     * @param metaPath  model_meta.txt 路径（可为 null）
     * @return 模型
     * @throws IOException 读取或解析失败
     */
    public static CnnModel load(Path modelPath, Path metaPath) throws IOException {
        try (InputStream model = Files.newInputStream(modelPath)) {
            try (InputStream meta = metaPath == null ? null : Files.newInputStream(metaPath)) {
                return loadWithMeta(model, meta);
            }
        }
    }

    // ----------------------------------------------------------------------
    // model_meta.txt 解析
    // ----------------------------------------------------------------------

    /** meta 解析结果：字符查表与固定长度（未出现则保持默认）。 */
    private static final class MetaInfo {
        int[] charIdTable;
        int maxLen = -1;
    }

    /**
     * 解析 model_meta.txt 中 {@code id -> 'c'} 形式的字符字典与 {@code 固定长度 L = N}。
     * 该文件为训练导出的人类可读文本，格式稳定；解析失败的行静默跳过。
     */
    private static MetaInfo parseMeta(InputStream in) throws IOException {
        String text = new String(readAll(in), StandardCharsets.UTF_8);
        MetaInfo info = new MetaInfo();
        int[] table = new int[CnnModel.CHAR_TABLE_SIZE];
        boolean anyChar = false;
        String[] lines = text.split("\n");
        for (String raw : lines) {
            String line = raw.strip();
            // 形如: 1 -> 'a'
            int arrow = line.indexOf("->");
            if (arrow > 0) {
                String left = line.substring(0, arrow).strip();
                String right = line.substring(arrow + 2).strip();
                if (isDigits(left) && right.length() >= 3) {
                    char quoted = right.charAt(0);
                    char ch = right.charAt(1);
                    if ((quoted == '\'' || quoted == '"') && ch < CnnModel.CHAR_TABLE_SIZE) {
                        int id = Integer.parseInt(left);
                        table[ch] = id;
                        anyChar = true;
                    }
                }
            }
            // 形如: 固定长度 L = 128（含全角/半角混排，用 'L' 定位）
            int lPos = line.indexOf("L =");
            if (lPos >= 0) {
                String tail = line.substring(lPos + 3).strip();
                int end = 0;
                while (end < tail.length() && Character.isDigit(tail.charAt(end))) {
                    end++;
                }
                if (end > 0) {
                    info.maxLen = Integer.parseInt(tail.substring(0, end));
                }
            }
        }
        if (anyChar) {
            info.charIdTable = table;
        }
        return info;
    }

    private static boolean isDigits(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    // ----------------------------------------------------------------------
    // JSON -> 数组
    // ----------------------------------------------------------------------

    /** 由 JSON {@code char_to_id}（char -> id）构造 ASCII 查表；非 ASCII 字符忽略。 */
    private static int[] buildCharIdTableFromJson(Object node) throws IOException {
        if (!(node instanceof Map)) {
            throw new IOException("模型字段 char_to_id 必须是对象");
        }
        int[] table = new int[CnnModel.CHAR_TABLE_SIZE];
        for (Map.Entry<?, ?> e : ((Map<?, ?>) node).entrySet()) {
            String key = String.valueOf(e.getKey());
            if (key.isEmpty()) {
                continue;
            }
            Object idNode = e.getValue();
            if (!(idNode instanceof Double)) {
                throw new IOException("char_to_id['" + key + "'] 必须是数字");
            }
            char ch = key.charAt(0);
            if (ch < CnnModel.CHAR_TABLE_SIZE) {
                table[ch] = (int) Math.round((Double) idNode);
            }
        }
        return table;
    }

    private static float[][] reshape2(Object node, int rows, int cols, String field)
            throws IOException {
        float[] flat = readVector(node, rows * cols, field);
        float[][] out = new float[rows][cols];
        for (int r = 0; r < rows; r++) {
            System.arraycopy(flat, r * cols, out[r], 0, cols);
        }
        return out;
    }

    private static float[][][] reshape3(Object node, int d0, int d1, int d2, String field)
            throws IOException {
        float[] flat = readVector(node, d0 * d1 * d2, field);
        float[][][] out = new float[d0][d1][d2];
        int p = 0;
        for (int i = 0; i < d0; i++) {
            for (int j = 0; j < d1; j++) {
                for (int k = 0; k < d2; k++) {
                    out[i][j][k] = flat[p++];
                }
            }
        }
        return out;
    }

    private static float[] readVector(Object node, int size, String field) throws IOException {
        if (!(node instanceof List)) {
            throw new IOException("模型字段 " + field + " 必须是数组");
        }
        List<?> list = (List<?>) node;
        if (list.size() != size) {
            throw new IOException("模型字段 " + field + " 长度应为 " + size + "，实际 " + list.size());
        }
        float[] vector = new float[size];
        for (int i = 0; i < size; i++) {
            Object v = list.get(i);
            if (!(v instanceof Double)) {
                throw new IOException("模型字段 " + field + "[" + i + "] 必须是数字");
            }
            vector[i] = (float) (double) (Double) v;
        }
        return vector;
    }

    /** 装载期流读取（热路径零涉及）。 */
    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(32 * 1024);
        byte[] chunk = new byte[8192];
        int read;
        while ((read = in.read(chunk)) > 0) {
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    /**
     * 最小递归下降 JSON 解析器：对象→LinkedHashMap、数组→ArrayList、数字→Double、
     * 字符串→String，其余字面量（true/false/null）解析为哨兵/ null。
     */
    private static final class JsonReader {
        private final String text;
        private int pos;

        JsonReader(String text) {
            this.text = text;
        }

        Object readValue() throws IOException {
            skipWhitespace();
            if (pos >= text.length()) {
                throw new IOException("JSON 意外结束");
            }
            char c = text.charAt(pos);
            if (c == '{') {
                return readObject();
            }
            if (c == '[') {
                return readArray();
            }
            if (c == '"') {
                return readString();
            }
            if (c == '-' || (c >= '0' && c <= '9')) {
                return readNumber();
            }
            if (text.startsWith("true", pos)) {
                pos += 4;
                return "true";
            }
            if (text.startsWith("false", pos)) {
                pos += 5;
                return "false";
            }
            if (text.startsWith("null", pos)) {
                pos += 4;
                return null;
            }
            throw new IOException("JSON 非法字符 '" + c + "' 位置 " + pos);
        }

        private Map<String, Object> readObject() throws IOException {
            Map<String, Object> map = new LinkedHashMap<>();
            pos++;
            skipWhitespace();
            if (peek() == '}') {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                if (peek() != '"') {
                    throw new IOException("JSON 对象键必须是字符串，位置 " + pos);
                }
                String key = readString();
                skipWhitespace();
                if (peek() != ':') {
                    throw new IOException("JSON 对象缺少 ':'，位置 " + pos);
                }
                pos++;
                map.put(key, readValue());
                skipWhitespace();
                char c = peek();
                if (c == ',') {
                    pos++;
                    continue;
                }
                if (c == '}') {
                    pos++;
                    return map;
                }
                throw new IOException("JSON 对象非法结尾字符 '" + c + "'，位置 " + pos);
            }
        }

        private List<Object> readArray() throws IOException {
            List<Object> list = new java.util.ArrayList<>();
            pos++;
            skipWhitespace();
            if (peek() == ']') {
                pos++;
                return list;
            }
            while (true) {
                list.add(readValue());
                skipWhitespace();
                char c = peek();
                if (c == ',') {
                    pos++;
                    continue;
                }
                if (c == ']') {
                    pos++;
                    return list;
                }
                throw new IOException("JSON 数组非法结尾字符 '" + c + "'，位置 " + pos);
            }
        }

        private String readString() throws IOException {
            pos++;
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (pos >= text.length()) {
                    throw new IOException("JSON 字符串未闭合");
                }
                char c = text.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    char esc = text.charAt(pos++);
                    switch (esc) {
                        case 'n': sb.append('\n'); break;
                        case 't': sb.append('\t'); break;
                        case 'r': sb.append('\r'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        default: sb.append(esc);
                    }
                } else {
                    sb.append(c);
                }
            }
        }

        private Double readNumber() throws IOException {
            int start = pos;
            while (pos < text.length() && isNumberChar(text.charAt(pos))) {
                pos++;
            }
            try {
                return Double.valueOf(text.substring(start, pos));
            } catch (NumberFormatException e) {
                throw new IOException("JSON 非法数字 '" + text.substring(start, pos) + "'", e);
            }
        }

        private static boolean isNumberChar(char c) {
            return (c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.'
                    || c == 'e' || c == 'E';
        }

        private char peek() throws IOException {
            if (pos >= text.length()) {
                throw new IOException("JSON 意外结束");
            }
            return text.charAt(pos);
        }

        private void skipWhitespace() {
            while (pos < text.length() && Character.isWhitespace(text.charAt(pos))) {
                pos++;
            }
        }

        void expectEnd() throws IOException {
            skipWhitespace();
            if (pos < text.length()) {
                throw new IOException("JSON 尾部存在多余内容，位置 " + pos);
            }
        }
    }
}