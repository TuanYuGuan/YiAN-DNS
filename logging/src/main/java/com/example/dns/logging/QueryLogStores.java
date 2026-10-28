package com.example.dns.logging;

import java.io.IOException;
import java.nio.file.Path;

/**
 * 存储工厂：按 storageType 装配 QueryLogStore。
 * JSONL → 按天轮转文件；MEMORY → 纯内存计数；H2/SQLITE 预留扩展位（当前回退 JSONL）。
 */
public final class QueryLogStores {

    private QueryLogStores() {
    }

    public static QueryLogStore create(QueryLogConfig config) throws IOException {
        if (!config.enabled()) {
            return null;
        }
        return switch (config.storageType()) {
            case QueryLogConfig.STORAGE_MEMORY -> new MemoryQueryLogStore();
            default -> new JsonFileQueryLogStore(Path.of(config.path()), config.retentionHours());
        };
    }
}