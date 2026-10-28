package com.example.dns.metrics;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;

public final class InMemoryMetricsRegistry implements MetricsRegistry {

    private static final String QUERY_TOTAL = "dns.query.total";
    private static final int QPS_WINDOW_SECONDS = 60;

    private final Map<String, LongAdder> counters = new ConcurrentHashMap<>();
    private final Map<String, LongAdder> latencySum = new ConcurrentHashMap<>();
    private final Map<String, LongAdder> latencyCount = new ConcurrentHashMap<>();
    private final SecondBucket[] qpsBuckets = new SecondBucket[QPS_WINDOW_SECONDS];

    public InMemoryMetricsRegistry() {
        for (int i = 0; i < QPS_WINDOW_SECONDS; i++) {
            qpsBuckets[i] = new SecondBucket();
        }
    }

    @Override
    public void incrementCounter(String name, String... tags) {
        counters.computeIfAbsent(qualify(name, tags), k -> new LongAdder()).increment();
        if (QUERY_TOTAL.equals(name) && (tags == null || tags.length == 0)) {
            tickQps();
        }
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

    /** 最近 60 秒滑动窗口 QPS：总查询数 / 窗口内活跃秒数（窗口未填满时不放大）。 */
    public double currentQps() {
        long second = System.currentTimeMillis() / 1000L;
        long sum = 0;
        int activeSeconds = 0;
        for (SecondBucket bucket : qpsBuckets) {
            long bucketSecond = bucket.second;
            if (bucketSecond > 0 && second - bucketSecond < QPS_WINDOW_SECONDS) {
                sum += bucket.count.sum();
                activeSeconds++;
            }
        }
        if (activeSeconds == 0) {
            return 0.0;
        }
        return (double) sum / Math.min(activeSeconds, QPS_WINDOW_SECONDS);
    }

    private void tickQps() {
        long second = System.currentTimeMillis() / 1000L;
        SecondBucket bucket = qpsBuckets[(int) Math.floorMod(second, QPS_WINDOW_SECONDS)];
        synchronized (bucket) {
            if (bucket.second != second) {
                bucket.second = second;
                bucket.count.reset();
            }
            bucket.count.increment();
        }
    }

    private String qualify(String name, String... tags) {
        if (tags == null || tags.length == 0) {
            return name;
        }
        return name + "{" + String.join(",", tags) + "}";
    }

    private static final class SecondBucket {
        volatile long second;
        final LongAdder count = new LongAdder();
    }
}