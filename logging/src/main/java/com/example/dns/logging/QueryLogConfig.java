package com.example.dns.logging;

import java.util.Locale;
import java.util.Objects;

/**
 * 查询日志运行配置：开关、落盘路径、保留天数、内存最大条目、缓冲大小、存储类型。
 * 存储类型：JSONL（按天轮转的 JSON Lines 文件，默认）或 MEMORY（仅内存队列，不落盘）。
 */
public record QueryLogConfig(
        boolean enabled,
        String path,
        int retentionDays,
        int maxEntries,
        int bufferSize,
        String storageType
) {
    public static final String STORAGE_JSONL = "JSONL";
    public static final String STORAGE_MEMORY = "MEMORY";

    public QueryLogConfig {
        path = path == null || path.isBlank() ? "data/querylog" : path.trim();
        if (retentionDays <= 0) {
            retentionDays = 7;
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

    public QueryLogConfig(boolean enabled, String path, int retentionDays) {
        this(enabled, path, retentionDays, 100_000, 8_192, STORAGE_JSONL);
    }

    public boolean fileBacked() {
        return STORAGE_JSONL.equals(storageType);
    }

    public static QueryLogConfig defaults() {
        return new QueryLogConfig(true, "data/querylog", 7, 100_000, 8_192, STORAGE_JSONL);
    }

    public static QueryLogConfig memoryOnly(int maxEntries) {
        return new QueryLogConfig(true, "data/querylog", 7, maxEntries, 8_192, STORAGE_MEMORY);
    }
}