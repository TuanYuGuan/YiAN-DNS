package com.example.dns.logging;

import java.util.concurrent.atomic.AtomicLong;

/**
 * 纯内存存储：仅计数不落盘，用于测试或对持久化无要求的场景。
 */
public final class MemoryQueryLogStore implements QueryLogStore {

    private final AtomicLong count = new AtomicLong();

    @Override
    public void append(QueryLogEntry entry) {
        count.incrementAndGet();
    }

    public long count() {
        return count.get();
    }

    @Override
    public void close() {
    }
}