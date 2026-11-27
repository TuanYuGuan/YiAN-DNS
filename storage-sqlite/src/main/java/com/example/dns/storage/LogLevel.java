/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

import java.util.Locale;

/**
 * 错误日志等级：只保留 WARN / ERROR / FATAL 三档，用于「写入阈值」比较。
 *
 * <p>阈值语义：{@code ERROR} 阈值只记录 ERROR 与 FATAL；{@code WARN} 阈值记录全部。
 * 使用 {@link #ordinal()} 做 O(1) 比较，热路径不解析字符串。</p>
 */
public enum LogLevel {

    /** 告警：可恢复的异常或需要关注的状态。 */
    WARN,
    /** 错误：请求处理失败、上游不可用等。 */
    ERROR,
    /** 致命：进程级故障（仅保留给极端场景，正常不应出现）。 */
    FATAL;

    /**
     * 当前等级是否达到写入阈值。
     *
     * @param threshold 阈值；为 null 时按 WARN（全部记录）处理
     * @return true 表示应当入队
     */
    public boolean atLeast(LogLevel threshold) {
        LogLevel limit = threshold == null ? WARN : threshold;
        return ordinal() >= limit.ordinal();
    }

    /**
     * 宽松解析等级名称（大小写不敏感）。
     *
     * @param raw 原始文本，如 {@code warn} / {@code ERROR}
     * @return 匹配的等级；无法识别时返回 null（由调用方决定回退值）
     */
    public static LogLevel parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}