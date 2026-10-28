package com.example.dns.logging;

import java.util.Locale;
import java.util.Objects;

/**
 * 查询日志运行配置：开关、落盘路径、保留时长（小时）、内存最大条目、缓冲大小、存储类型。
 * 保留时长统一以小时为单位存储（如 168 = 7 天、720 = 30 天、2160 = 90 天）。
 * 存储类型：JSONL（按天轮转的 JSON Lines 文件，默认）或 MEMORY（仅内存队列，不落盘）。
 */
public record QueryLogConfig(
        boolean enabled,
        String path,
        int retentionHours,
        int maxEntries,
        int bufferSize,
        String storageType
) {
    public static final String STORAGE_JSONL = "JSONL";
    public static final String STORAGE_MEMORY = "MEMORY";
    public static final int DEFAULT_RETENTION_HOURS = 168;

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
    }

    /** 便捷构造器：第三参语义为保留天数（自动换算为小时存储）。 */
    public QueryLogConfig(boolean enabled, String path, int retentionDays) {
        this(enabled, path, retentionDays * 24, 100_000, 8_192, STORAGE_JSONL);
    }

    public boolean fileBacked() {
        return STORAGE_JSONL.equals(storageType);
    }

    public static QueryLogConfig defaults() {
        return new QueryLogConfig(true, "data/querylog", DEFAULT_RETENTION_HOURS,
                100_000, 8_192, STORAGE_JSONL);
    }

    public static QueryLogConfig memoryOnly(int maxEntries) {
        return new QueryLogConfig(true, "data/querylog", DEFAULT_RETENTION_HOURS,
                maxEntries, 8_192, STORAGE_MEMORY);
    }
}