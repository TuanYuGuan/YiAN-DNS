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

package com.example.dns.config;

import java.util.List;
import java.util.Locale;

/**
 * 保留时长字符串解析器：把 {@code 1h / 6h / 12h / 1d / 7d / 30d / 90d / 180d} 以及
 * 自定义小时数（如 {@code 36h}、{@code 3d}）统一解析为毫秒数。
 * <p>
 * 语义约定：
 * <ul>
 *   <li>大小写不敏感，允许首尾空白；</li>
 *   <li>数字必须为正整数（{@code 0h}、{@code -1d}、{@code 1.5h} 均视为非法）；</li>
 *   <li>换算上限 {@value #MAX_HOURS} 小时（约 10 年），超限按非法处理，防止 {@code ×3_600_000L} 溢出；</li>
 *   <li>非法输入返回 {@link #INVALID}（-1），由调用方决定回退默认值或报校验错误。</li>
 * </ul>
 * 三档配置项（{@code storage.statisticsRetention / queryLogRetention / auditLogRetention}）
 * 共用本解析器；前端下拉预设见 {@link #PRESETS}。
 */
public final class RetentionMillis {

    /** 解析失败标记值。 */
    public static final long INVALID = -1L;

    /** 允许的最大小时数（约 10 年），超出视为非法，避免毫秒换算溢出。 */
    public static final int MAX_HOURS = 87_600;

    /** 前端下拉的标准预设（自定义值仍按同一语法解析，如 {@code 36h}）。 */
    public static final List<String> PRESETS =
            List.of("1h", "6h", "12h", "1d", "7d", "30d", "90d", "180d");

    private static final long HOUR_MS = 3_600_000L;
    private static final long DAY_MS = 24 * HOUR_MS;

    private RetentionMillis() {
    }

    /**
     * 解析保留时长为毫秒数。
     *
     * @param raw 形如 {@code 36h}、{@code 7d} 的时长文本，允许 null/空白
     * @return 正毫秒数；null、空白、语法非法或超出上限时返回 {@link #INVALID}
     */
    public static long parseToMillis(String raw) {
        if (raw == null) {
            return INVALID;
        }
        String value = raw.trim().toLowerCase(Locale.ROOT);
        if (value.length() < 2) {
            return INVALID;
        }
        char unit = value.charAt(value.length() - 1);
        String number = value.substring(0, value.length() - 1);
        if (!isPositiveDigits(number)) {
            return INVALID;
        }
        long count;
        try {
            count = Long.parseLong(number);
        } catch (NumberFormatException e) {
            return INVALID;
        }
        long hours = switch (unit) {
            case 'h' -> count;
            case 'd' -> count * 24;
            default -> -1;
        };
        if (hours <= 0 || hours > MAX_HOURS) {
            return INVALID;
        }
        return hours * HOUR_MS;
    }

    /**
     * 判断保留时长文本是否合法（能被 {@link #parseToMillis(String)} 正常解析）。
     *
     * @param raw 时长文本
     * @return true 表示格式合法
     */
    public static boolean isValid(String raw) {
        return parseToMillis(raw) != INVALID;
    }

    /**
     * 解析并回退：非法值（含 null/空白）回退到给定默认值。
     *
     * @param raw          时长文本
     * @param defaultRaw   非法时采用的默认时长文本
     * @return 正毫秒数（默认值本身不合法时按 7d 兜底）
     */
    public static long parseOrDefault(String raw, String defaultRaw) {
        long millis = parseToMillis(raw);
        if (millis != INVALID) {
            return millis;
        }
        millis = parseToMillis(defaultRaw);
        return millis == INVALID ? 7 * DAY_MS : millis;
    }

    /** 仅由 1-9 开头、长度受限的正整数字符串（防超长数字与 0 前缀歧义）。 */
    private static boolean isPositiveDigits(String number) {
        if (number.isEmpty() || number.length() > 7) {
            return false;
        }
        if (number.charAt(0) == '0') {
            return false;
        }
        for (int i = 0; i < number.length(); i++) {
            char c = number.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}