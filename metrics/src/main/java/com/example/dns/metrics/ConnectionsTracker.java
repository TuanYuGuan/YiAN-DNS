package com.example.dns.metrics;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 各传输协议活跃连接数追踪：TCP/DoT/DoH 连接建立时 open、断开时 close。
 * UDP 无连接概念不参与计数；DoQ（Kwik 0.8.6 无公开连接关闭回调）不参与计数。
 * 线程安全，计数下限为 0（异常路径重复 close 不会为负）。
 */
public final class ConnectionsTracker {

    private final Map<String, AtomicInteger> active = new ConcurrentHashMap<>();

    public void open(String protocol) {
        active.computeIfAbsent(protocol, k -> new AtomicInteger()).incrementAndGet();
    }

    public void close(String protocol) {
        AtomicInteger counter = active.get(protocol);
        if (counter == null) {
            return;
        }
        counter.updateAndGet(current -> current > 0 ? current - 1 : 0);
    }

    public long activeCount(String protocol) {
        AtomicInteger counter = active.get(protocol);
        return counter == null ? 0L : counter.get();
    }

    public long totalActive() {
        return active.values().stream().mapToLong(AtomicInteger::get).sum();
    }

    public Map<String, Long> snapshot() {
        return Map.copyOf(active.entrySet().stream()
                .collect(java.util.stream.Collectors.toMap(
                        Map.Entry::getKey, e -> (long) e.getValue().get())));
    }
}