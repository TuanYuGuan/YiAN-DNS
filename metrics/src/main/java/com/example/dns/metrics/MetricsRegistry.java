package com.example.dns.metrics;

public interface MetricsRegistry {

    void incrementCounter(String name, String... tags);

    void recordLatency(String name, long millis);

    long getCounterValue(String name);
}