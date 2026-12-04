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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 从 classpath 资源 {@code /model/qps_mlp.json} 加载 MLP 权重到原生数组。
 *
 * <p>100% 纯 JDK：内置一个面向模型文件的最小 JSON 解析器（对象/数组/数字/字符串），
 * 只为读取固定 schema 的权重文件服务，不支持注释与转义 unicode——任何解析失败以异常
 * 抛给装配层降级（沿用"模型不可用则预测引擎不启动"的宽松装配策略）。</p>
 *
 * <p>模型文件 schema（数值全部 double，装载转 float）：</p>
 * <pre>{@code
 * {
 *   "hiddenWeights": [[7 floats] x16],   // 输入层→隐藏层
 *   "hiddenBiases":  [16 floats],
 *   "outputWeights": [16 floats],        // 隐藏层→输出层(线性)
 *   "outputBias":    float,
 *   "inputMin": [7 floats], "inputMax": [7 floats],   // Min-Max 归一化区间（训练端统计）
 *   "labelMin": float, "labelMax": float              // 解析次数反归一化区间
 * }
 * }</pre>
 */
public final class MlpModelLoader {

    /** 随 jar 打包的默认模型资源路径。 */
    public static final String DEFAULT_RESOURCE = "/model/qps_mlp.json";

    private MlpModelLoader() {
    }

    /**
     * 加载 classpath 默认模型。
     *
     * @return 通过维度校验的模型
     * @throws IOException 资源缺失或读取失败
     */
    public static MlpModel loadDefault() throws IOException {
        try (InputStream in = MlpModelLoader.class.getResourceAsStream(DEFAULT_RESOURCE)) {
            if (in == null) {
                throw new IOException("模型资源不存在: " + DEFAULT_RESOURCE);
            }
            return load(in);
        }
    }

    /**
     * 从输入流解析模型（在线学习持久化/测试注入共用入口）。
     *
     * @param in JSON 输入流（调用方负责关闭）
     * @return 通过维度校验的模型
     * @throws IOException 读取或解析失败
     */
    public static MlpModel load(InputStream in) throws IOException {
        byte[] bytes = readAll(in);
        String text = new String(bytes, StandardCharsets.UTF_8);
        JsonReader reader = new JsonReader(text);
        Object root = reader.readValue();
        reader.expectEnd();
        if (!(root instanceof Map)) {
            throw new IOException("模型 JSON 根节点必须是对象");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) root;

        float[][] w1 = readMatrix(obj.get("hiddenWeights"),
                MlpModel.HIDDEN_SIZE, MlpModel.INPUT_SIZE, "hiddenWeights");
        float[] b1 = readVector(obj.get("hiddenBiases"), MlpModel.HIDDEN_SIZE, "hiddenBiases");
        float[] w2 = readVector(obj.get("outputWeights"), MlpModel.HIDDEN_SIZE, "outputWeights");
        float b2 = (float) requireNumber(obj.get("outputBias"), "outputBias");
        float[] inMin = readVector(obj.get("inputMin"), MlpModel.INPUT_SIZE, "inputMin");
        float[] inMax = readVector(obj.get("inputMax"), MlpModel.INPUT_SIZE, "inputMax");
        float labelMin = (float) requireNumber(obj.get("labelMin"), "labelMin");
        float labelMax = (float) requireNumber(obj.get("labelMax"), "labelMax");
        // MlpModel 紧凑构造器承担全部维度/区间合法性校验，违规直接抛 IAE
        return new MlpModel(w1, b1, w2, b2, inMin, inMax, labelMin, labelMax);
    }

    /** 流读取（仅启动/装载期使用，热路径零涉及）。 */
    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(16 * 1024);
        byte[] chunk = new byte[8192];
        int read;
        while ((read = in.read(chunk)) > 0) {
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    private static float[][] readMatrix(Object node, int rows, int cols, String field)
            throws IOException {
        if (!(node instanceof java.util.List)) {
            throw new IOException("模型字段 " + field + " 必须是二维数组");
        }
        java.util.List<?> outer = (java.util.List<?>) node;
        if (outer.size() != rows) {
            throw new IOException("模型字段 " + field + " 行数应为 " + rows + "，实际 " + outer.size());
        }
        float[][] matrix = new float[rows][];
        for (int r = 0; r < rows; r++) {
            matrix[r] = readVector(outer.get(r), cols, field + "[" + r + "]");
        }
        return matrix;
    }

    private static float[] readVector(Object node, int size, String field) throws IOException {
        if (!(node instanceof java.util.List)) {
            throw new IOException("模型字段 " + field + " 必须是数组");
        }
        java.util.List<?> list = (java.util.List<?>) node;
        if (list.size() != size) {
            throw new IOException("模型字段 " + field + " 长度应为 " + size + "，实际 " + list.size());
        }
        float[] vector = new float[size];
        for (int i = 0; i < size; i++) {
            vector[i] = (float) requireNumber(list.get(i), field + "[" + i + "]");
        }
        return vector;
    }

    private static double requireNumber(Object node, String field) throws IOException {
        if (!(node instanceof Double)) {
            throw new IOException("模型字段 " + field + " 必须是数字");
        }
        return (Double) node;
    }

    /**
     * 最小递归下降 JSON 解析器：对象→LinkedHashMap、数组→ArrayList、数字→Double、
     * 字符串→String，支持基本转义；其余字面量（true/false/null）解析为 String 哨兵，
     * 模型 schema 不使用这些类型，误用会被 requireNumber/readVector 拒绝。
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
            pos++; // '{'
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

        private java.util.List<Object> readArray() throws IOException {
            java.util.List<Object> list = new java.util.ArrayList<>();
            pos++; // '['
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
            pos++; // '"'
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