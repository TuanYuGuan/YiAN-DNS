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