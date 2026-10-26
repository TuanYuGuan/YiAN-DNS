package com.example.dns.logging;

import java.io.IOException;

/**
 * 查询日志持久化抽象：默认提供 JSONL 文件与纯内存两种实现，可扩展 H2/SQLite 等。
 * append 由 QueryLogService 的异步写线程独占调用，实现无需考虑并发写。
 */
public interface QueryLogStore extends AutoCloseable {

    void append(QueryLogEntry entry) throws IOException;

    default void flush() throws IOException {
    }

    @Override
    void close() throws IOException;
}