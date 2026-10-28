package com.example.dns.metrics;

public interface MetricsRegistry {

    void incrementCounter(String name, String... tags);

    void recordLatency(String name, long millis);

    /** 带标签的时延记录：默认忽略标签，按名称记录（实现可覆盖以支持按维度聚合）。 */
    default void recordLatency(String name, long millis, String... tags) {
        recordLatency(name, millis);
    }

    long getCounterValue(String name);
}