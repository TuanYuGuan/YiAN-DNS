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
 * 语义化版本（{@code v<主>.<次>.<补丁>}，可选「-代号」后缀如 {@code v1.0.2-Lite}）数值比较器。
 *
 * <p><b>防降级陷阱红线</b>：严禁字符串 {@code compareTo}（会把 {@code v1.9.0} 判为大于
 * {@code v1.10.0}）。本类将三段拆分为 {@code int} 逐段数值比较：先主版本、再次版本、最后补丁。</p>
 *
 * <p>{@code v1.10.0} 与 {@code v1.9.0} 比较：主版本相同（1=1），次版本 10 &gt; 9 → {@code v1.10.0} 更新。</p>
 *
 * <p>「-代号」后缀为产品线代号（如 {@code v1.0.2-Lite}），<b>不参与</b>数值比较：
 * {@code v1.0.2-Lite} 与 {@code v1.0.2} 数值相等。</p>
 *
 * <p><b>线程安全</b>：不可变对象。</p>
 */
public final class SemanticVersion implements Comparable<SemanticVersion> {

    private final int major;
    private final int minor;
    private final int patch;
    private final String raw;

    private SemanticVersion(int major, int minor, int patch, String raw) {
        this.major = major;
        this.minor = minor;
        this.patch = patch;
        this.raw = raw;
    }

    /**
     * 解析版本号（容忍前导 {@code v}/{@code V}，忽略第三段之后的多余段；
     * 「-代号」后缀如 {@code v1.0.2-Lite} 不参与数值比较，解析时剥离）。
     *
     * @param version 形如 {@code v1.0.1}、{@code 1.10.0}、{@code v1.0.2-Lite}
     * @return 版本对象
     * @throws IllegalArgumentException 为空或段缺失/非数字
     */
    public static SemanticVersion parse(String version) {
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("version is blank");
        }
        String trimmed = version.trim();
        if (trimmed.startsWith("v") || trimmed.startsWith("V")) {
            trimmed = trimmed.substring(1);
        }
        String[] parts = trimmed.split("\\.");
        if (parts.length < 3) {
            throw new IllegalArgumentException("version must be vX.Y.Z: " + version);
        }
        // 「主版本号-代号」产品格式（如 v1.0.2-Lite）：代号不参与数值比较，解析时剥离
        String patchPart = parts[2].trim();
        int dash = patchPart.indexOf('-');
        if (dash >= 0) {
            patchPart = patchPart.substring(0, dash);
        }
        try {
            return new SemanticVersion(
                    Integer.parseInt(parts[0].trim()),
                    Integer.parseInt(parts[1].trim()),
                    Integer.parseInt(patchPart),
                    version);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("non-numeric version segment: " + version, e);
        }
    }

    /**
     * 数值比较两个版本号。
     *
     * @return 负数表示 {@code a<b}，0 表示相等，正数表示 {@code a>b}
     */
    public static int compare(String a, String b) {
        return parse(a).compareTo(parse(b));
    }

    @Override
    public int compareTo(SemanticVersion other) {
        if (major != other.major) {
            return Integer.compare(major, other.major);
        }
        if (minor != other.minor) {
            return Integer.compare(minor, other.minor);
        }
        return Integer.compare(patch, other.patch);
    }

    public int major() {
        return major;
    }

    public int minor() {
        return minor;
    }

    public int patch() {
        return patch;
    }

    @Override
    public String toString() {
        return raw;
    }
}