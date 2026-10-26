package com.example.dns.metrics;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

public final class InMemoryMetricsRegistry implements MetricsRegistry {

    private final Map<String, LongAdder> counters = new ConcurrentHashMap<>();
    private final Map<String, LongAdder> latencySum = new ConcurrentHashMap<>();
    private final Map<String, LongAdder> latencyCount = new ConcurrentHashMap<>();

    @Override
    public void incrementCounter(String name, String... tags) {
        counters.computeIfAbsent(qualify(name, tags), k -> new LongAdder()).increment();
    }

    @Override
    public void recordLatency(String name, long millis) {
        latencySum.computeIfAbsent(name, k -> new LongAdder()).add(millis);
        latencyCount.computeIfAbsent(name, k -> new LongAdder()).increment();
    }

    @Override
    public long getCounterValue(String name) {
        LongAdder adder = counters.get(name);
        return adder == null ? 0L : adder.sum();
    }

    public double averageLatency(String name) {
        LongAdder sum = latencySum.get(name);
        LongAdder count = latencyCount.get(name);
        if (sum == null || count == null || count.sum() == 0) {
            return 0.0;
        }
        return (double) sum.sum() / count.sum();
    }

    private String qualify(String name, String... tags) {
        if (tags == null || tags.length == 0) {
            return name;
        }
        return name + "{" + String.join(",", tags) + "}";
    }
}