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

/**
 * 查询日志持久化抽象。
 * <p>
 * v1.1.0-Beta3 起唯一实现为 storage-sqlite 模块的 {@code SqliteQueryLogStore}
 * （JSONL 文件与纯内存 store 已随旧通道整体移除；无持久化的内存运行方式由
 * {@code QueryLogService.create(config, null)} 表达，不经过本接口）。
 * append 由 QueryLogService 的异步写线程独占调用，实现无需考虑并发写。
 */
public interface QueryLogStore extends AutoCloseable {

    void append(QueryLogEntry entry) throws IOException;

    default void flush() throws IOException {
    }

    /**
     * 清理过期数据：保留时长由 {@code storage.queryLogRetention}（SQLite 通道）决定；
     * 默认空实现（无持久化的内存模式无需清理）。
     */
    default void purge() throws IOException {
    }

    /** 清空已持久化数据（SQLite query_logs 表）；默认空实现。 */
    default void clear() throws IOException {
    }

    @Override
    void close() throws IOException;
}