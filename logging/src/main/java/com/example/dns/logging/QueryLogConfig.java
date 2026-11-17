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

package com.example.dns.logging;

import java.util.Locale;
import java.util.Objects;

/**
 * 查询日志运行配置：开关、落盘路径、保留时长（小时）、内存最大条目、缓冲大小、存储类型、统计窗口（小时）。
 * 保留时长统一以小时为单位存储（如 168 = 7 天、720 = 30 天、2160 = 90 天）。
 * 存储类型：JSONL（按天轮转的 JSON Lines 文件，默认）或 MEMORY（仅内存队列，不落盘）。
 * statsRetentionHours：统计小时桶滚动窗口，默认 24。
 */
public record QueryLogConfig(
        boolean enabled,
        String path,
        int retentionHours,
        int maxEntries,
        int bufferSize,
        String storageType,
        int statsRetentionHours
) {
    public static final String STORAGE_JSONL = "JSONL";
    public static final String STORAGE_MEMORY = "MEMORY";
    public static final int DEFAULT_RETENTION_HOURS = 168;
    public static final int DEFAULT_STATS_RETENTION_HOURS = 24;

    public QueryLogConfig {
        path = path == null || path.isBlank() ? "data/querylog" : path.trim();
        if (retentionHours <= 0) {
            retentionHours = DEFAULT_RETENTION_HOURS;
        }
        if (maxEntries <= 0) {
            maxEntries = 100_000;
        }
        if (bufferSize <= 0) {
            bufferSize = 8_192;
        }
        storageType = storageType == null || storageType.isBlank()
                ? STORAGE_JSONL : storageType.trim().toUpperCase(Locale.ROOT);
        if (!STORAGE_JSONL.equals(storageType) && !STORAGE_MEMORY.equals(storageType)) {
            storageType = STORAGE_JSONL;
        }
        if (statsRetentionHours <= 0) {
            statsRetentionHours = DEFAULT_STATS_RETENTION_HOURS;
        }
    }

    /** 旧 6 参构造器：统计窗口默认 24 小时。 */
    public QueryLogConfig(boolean enabled, String path, int retentionHours, int maxEntries,
                          int bufferSize, String storageType) {
        this(enabled, path, retentionHours, maxEntries, bufferSize, storageType,
                DEFAULT_STATS_RETENTION_HOURS);
    }

    /** 便捷构造器：第三参语义为保留天数（自动换算为小时存储）。 */
    public QueryLogConfig(boolean enabled, String path, int retentionDays) {
        this(enabled, path, retentionDays * 24, 100_000, 8_192, STORAGE_JSONL,
                DEFAULT_STATS_RETENTION_HOURS);
    }

    public boolean fileBacked() {
        return STORAGE_JSONL.equals(storageType);
    }

    public static QueryLogConfig defaults() {
        return new QueryLogConfig(true, "data/querylog", DEFAULT_RETENTION_HOURS,
                100_000, 8_192, STORAGE_JSONL, DEFAULT_STATS_RETENTION_HOURS);
    }

    public static QueryLogConfig memoryOnly(int maxEntries) {
        return new QueryLogConfig(true, "data/querylog", DEFAULT_RETENTION_HOURS,
                maxEntries, 8_192, STORAGE_MEMORY, DEFAULT_STATS_RETENTION_HOURS);
    }
}