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


/**
 * 查询日志运行配置：开关、内存环形缓冲容量、异步队列容量、统计小时桶窗口。
 * <p>
 * <b>v1.1.0-Beta3 配置弃用说明：</b>JSONL 文件通道已整体移除，本配置不再携带
 * {@code path}（原 {@code logging.queryLogPath}）与 {@code storageType}
 * （原 {@code logging.storageType}）与 {@code retentionHours}
 * （原 {@code logging.retentionHours}）——解析日志唯一持久化通道为
 * SQLite {@code query_logs} 表，保留时长由 {@code storage.queryLogRetention}
 * 独立控制；旧字段若残留在配置文件中会被配置映射静默忽略（不报错）。
 * <p>
 * 非法值（≤0 / null）在紧凑构造器中归一为内置默认，保证内存参数永远合法。
 */
public record QueryLogConfig(
        boolean enabled,
        int maxEntries,
        int bufferSize,
        int statsRetentionHours
) {
    public static final int DEFAULT_MAX_ENTRIES = 100_000;
    public static final int DEFAULT_BUFFER_SIZE = 8_192;
    public static final int DEFAULT_STATS_RETENTION_HOURS = 24;

    public QueryLogConfig {
        if (maxEntries <= 0) {
            maxEntries = DEFAULT_MAX_ENTRIES;
        }
        if (bufferSize <= 0) {
            bufferSize = DEFAULT_BUFFER_SIZE;
        }
        if (statsRetentionHours <= 0) {
            statsRetentionHours = DEFAULT_STATS_RETENTION_HOURS;
        }

    }

    /** 默认配置：启用、10 万条环形缓冲、8192 队列、24 小时统计窗口。 */
    public static QueryLogConfig defaults() {
        return new QueryLogConfig(true, DEFAULT_MAX_ENTRIES, DEFAULT_BUFFER_SIZE,
                DEFAULT_STATS_RETENTION_HOURS);
    }

    /**
     * 仅内存模式（SQLite 不可用时的降级通道）：数据保留在环形缓冲，进程退出即清空。
     *
     * @param maxEntries 环形缓冲容量
     * @return 启用但无持久化 store 的配置
     */
    public static QueryLogConfig memoryOnly(int maxEntries) {
        return new QueryLogConfig(true, maxEntries, DEFAULT_BUFFER_SIZE,
                DEFAULT_STATS_RETENTION_HOURS);
    }
}