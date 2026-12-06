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

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 客户端视角的 AI 模型版本元数据（{@code GET /api/v1/ai/model/latest} 响应解析结果）。
 *
 * <p>与 API-Server 侧 {@code ai-model-meta.json} 字段对齐；解析使用手写极简解析器
 * {@link FlatJson}（零第三方依赖），仅取顶层标量字段。</p>
 *
 * @param version      语义化版本
 * @param sha256       模型权重文件 SHA-256（小写十六进制）
 * @param sizeBytes    模型权重文件字节数（&lt;=0 表示服务端未提供，跳过长度校验）
 * @param modelFile    模型权重文件名
 * @param metaFile     模型配置文件名
 * @param forceUpdate  云端强制回滚标记：latest 指针指向历史版本时为 true，
 *                     {@link AiModelUpdater} 据此跳过 SemVer“严格大于”门槛直接热替换
 * @param accuracy     验证准确率（0~1；服务端未提供或模型内无 meta 段为 0）
 * @param trainSamples 训练样本总数（服务端未提供或模型内无 meta 段为 0）
 * @param releaseDate  发布/归档日期（服务端未提供为空串）
 */
public record AiModelMeta(String version, String sha256, long sizeBytes,
                          String modelFile, String metaFile, boolean forceUpdate,
                          double accuracy, long trainSamples, String releaseDate) {

    public static final String DEFAULT_MODEL_FILE = "dga_cnn_model.json";
    public static final String DEFAULT_META_FILE = "model_meta.txt";

    /** 5 参便捷构造：{@code forceUpdate} 默认 false、指标字段默认空（兼容旧服务端响应）。 */
    public AiModelMeta(String version, String sha256, long sizeBytes,
                       String modelFile, String metaFile) {
        this(version, sha256, sizeBytes, modelFile, metaFile, false, 0.0, 0L, "");
    }

    /** 6 参便捷构造：指标字段默认空（兼容既有调用点）。 */
    public AiModelMeta(String version, String sha256, long sizeBytes,
                       String modelFile, String metaFile, boolean forceUpdate) {
        this(version, sha256, sizeBytes, modelFile, metaFile, forceUpdate, 0.0, 0L, "");
    }

    public static AiModelMeta parse(String json) {
        Map<String, Object> map = FlatJson.parseObject(json);
        Object version = map.get("version");
        if (!(version instanceof String v) || v.isBlank()) {
            throw new IllegalArgumentException("version missing");
        }
        Object sha = map.get("sha256");
        Object size = map.get("sizeBytes");
        Object model = map.get("modelFile");
        Object meta = map.get("metaFile");
        Object acc = map.get("accuracy");
        Object samples = map.get("trainSamples");
        Object release = map.get("releaseDate");
        return new AiModelMeta(
                v,
                sha instanceof String s ? s : "",
                size instanceof Number n ? n.longValue() : 0L,
                (model instanceof String m && !m.isBlank()) ? m : DEFAULT_MODEL_FILE,
                (meta instanceof String mt && !mt.isBlank()) ? mt : DEFAULT_META_FILE,
                Boolean.TRUE.equals(map.get("forceUpdate")),
                acc instanceof Number n ? n.doubleValue() : 0.0,
                samples instanceof Number n ? n.longValue() : 0L,
                release instanceof String r ? r : "");
    }

    /**
     * 解析云端版本列表 JSON（{@code {"versions":[{...},{...}]}} 或裸数组）。
     *
     * <p>实现：定位首个顶层 {@code [}，按<b>大括号平衡 + 字符串/转义感知</b>
     * 切分每个顶层对象，逐个交 {@link #parse} 复用既有解析；非法元素跳过
     * （列表展示容错，不整体失败）。零第三方依赖，与 {@code FlatJson} 同风格。</p>
     *
     * @param json 版本列表响应体
     * @return 条目列表（缺失/畸形返回空列表，绝不抛异常）
     */
    public static java.util.List<AiModelMeta> parseVersionList(String json) {
        java.util.List<AiModelMeta> result = new java.util.ArrayList<>();
        if (json == null || json.isBlank()) {
            return result;
        }
        int bracket = json.indexOf('[');
        if (bracket < 0) {
            return result;
        }
        int i = bracket + 1;
        int depth = 0;
        int objectStart = -1;
        boolean inString = false;
        boolean escaped = false;
        while (i < json.length()) {
            char c = json.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inString = false;
                }
                i++;
                continue;
            }
            switch (c) {
                case '"' -> inString = true;
                case '{' -> {
                    if (depth == 0) {
                        objectStart = i;
                    }
                    depth++;
                }
                case '}' -> {
                    depth--;
                    if (depth == 0 && objectStart >= 0) {
                        try {
                            result.add(parse(json.substring(objectStart, i + 1)));
                        } catch (RuntimeException skipped) {
                            // 单条目畸形：跳过，不影响其余版本展示
                        }
                        objectStart = -1;
                    }
                }
                case ']' -> {
                    if (depth == 0) {
                        return result;
                    }
                }
                default -> {
                }
            }
            i++;
        }
        return result;
    }

    /**
     * 极简平面 JSON 解析器（仅顶层对象：字符串/数字/布尔/null；嵌套值跳过标记）。
     * 手写递归下降，零第三方依赖。
     */
    static final class FlatJson {

        private FlatJson() {
        }

        static Map<String, Object> parseObject(String body) {
            if (body == null) {
                throw new IllegalArgumentException("empty body");
            }
            int i = skipWs(body, 0);
            if (i >= body.length() || body.charAt(i) != '{') {
                throw new IllegalArgumentException("expected '{'");
            }
            i = skipWs(body, i + 1);
            Map<String, Object> result = new LinkedHashMap<>();
            if (i < body.length() && body.charAt(i) == '}') {
                return result;
            }
            while (true) {
                i = skipWs(body, i);
                if (i >= body.length() || body.charAt(i) != '"') {
                    throw new IllegalArgumentException("expected field name");
                }
                int[] afterKey = new int[1];
                String key = readString(body, i, afterKey);
                i = skipWs(body, afterKey[0]);
                if (i >= body.length() || body.charAt(i) != ':') {
                    throw new IllegalArgumentException("expected ':'");
                }
                i = skipWs(body, i + 1);
                int[] afterVal = new int[1];
                Object value = readValue(body, i, afterVal);
                result.put(key, value);
                i = skipWs(body, afterVal[0]);
                if (i < body.length() && body.charAt(i) == ',') {
                    i++;
                    continue;
                }
                if (i < body.length() && body.charAt(i) == '}') {
                    return result;
                }
                throw new IllegalArgumentException("expected ',' or '}'");
            }
        }

        private static Object readValue(String s, int i, int[] after) {
            if (i >= s.length()) {
                throw new IllegalArgumentException("unexpected end");
            }
            char c = s.charAt(i);
            if (c == '"') {
                return readString(s, i, after);
            }
            if (c == '{' || c == '[') {
                int depth = 0;
                boolean inString = false;
                boolean escaped = false;
                for (int j = i; j < s.length(); j++) {
                    char cur = s.charAt(j);
                    if (inString) {
                        if (escaped) {
                            escaped = false;
                        } else if (cur == '\\') {
                            escaped = true;
                        } else if (cur == '"') {
                            inString = false;
                        }
                        continue;
                    }
                    if (cur == '"') {
                        inString = true;
                    } else if (cur == '{' || cur == '[') {
                        depth++;
                    } else if (cur == '}' || cur == ']') {
                        depth--;
                        if (depth == 0) {
                            after[0] = j + 1;
                            return "<nested>";
                        }
                    }
                }
                throw new IllegalArgumentException("unbalanced nested value");
            }
            int j = i;
            while (j < s.length() && ",}] \t\r\n".indexOf(s.charAt(j)) < 0) {
                j++;
            }
            String literal = s.substring(i, j);
            after[0] = j;
            switch (literal) {
                case "true":
                    return Boolean.TRUE;
                case "false":
                    return Boolean.FALSE;
                case "null":
                    return null;
                default:
                    try {
                        if (literal.contains(".") || literal.contains("e") || literal.contains("E")) {
                            return Double.parseDouble(literal);
                        }
                        return Long.parseLong(literal);
                    } catch (NumberFormatException e) {
                        throw new IllegalArgumentException("invalid literal: " + literal);
                    }
            }
        }

        private static String readString(String s, int start, int[] after) {
            StringBuilder sb = new StringBuilder();
            int i = start + 1;
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == '"') {
                    after[0] = i + 1;
                    return sb.toString();
                }
                if (c == '\\') {
                    i++;
                    if (i >= s.length()) {
                        break;
                    }
                    char esc = s.charAt(i);
                    switch (esc) {
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'u' -> {
                            if (i + 4 >= s.length()) {
                                throw new IllegalArgumentException("bad \\u escape");
                            }
                            sb.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16));
                            i += 4;
                        }
                        default -> throw new IllegalArgumentException("bad escape: \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
                i++;
            }
            throw new IllegalArgumentException("unterminated string");
        }

        private static int skipWs(String s, int i) {
            while (i < s.length() && Character.isWhitespace(s.charAt(i))) {
                i++;
            }
            return i;
        }
    }
}