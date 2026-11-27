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
        recordLatency(name, millis, new String[0]);
    }

    @Override
    public void recordLatency(String name, long millis, String... tags) {
        String key = qualify(name, tags);
        latencySum.computeIfAbsent(key, k -> new LongAdder()).add(millis);
        latencyCount.computeIfAbsent(key, k -> new LongAdder()).increment();
    }

    /** 当前已登记的计数器名称快照（含带标签键，如 dns.upstream.queries{223.5.5.5:53}）。 */
    public java.util.Set<String> counterNames() {
        return java.util.Set.copyOf(counters.keySet());
    }

    /** 清空全部计数器、时延聚合与 QPS 滑窗（管理端"清除统计数据"）。 */
    public void clear() {
        counters.clear();
        latencySum.clear();
        latencyCount.clear();
        for (SecondBucket bucket : qpsBuckets) {
            synchronized (bucket) {
                bucket.second = 0;
                bucket.count.reset();
            }
        }
    }

    @Override
    public long getCounterValue(String name) {
        LongAdder adder = counters.get(name);
        return adder == null ? 0L : adder.sum();
    }

    /**
     * 重启回填计数：把 SQLite 持久化的累计值 seed 进指定限定名计数器。
     * <p>
     * 必须先于查询流水线启动调用（装配期单线程执行，与热路径无竞态）；
     * seed 语义为"重置后加上历史累计值"，重复 seed 同一名称会覆盖旧值而不是累加。
     *
     * @param qualifiedName 限定计数器名（含标签键，如 {@code dns.protocol{DOT}}）
     * @param value         历史累计值，负数按 0 处理
     */
    public void seedCounter(String qualifiedName, long value) {
        if (qualifiedName == null || qualifiedName.isBlank()) {
            return;
        }
        LongAdder adder = counters.computeIfAbsent(qualifiedName, k -> new LongAdder());
        adder.reset();
        adder.add(Math.max(0L, value));
    }

    /**
     * 全部计数器当前值快照（限定名 → 累计值），供 SQLite 统计刷盘任务周期采集。
     *
     * @return 不可变快照副本；计数器为空时返回空 Map
     */
    public java.util.Map<String, Long> counterSnapshot() {
        java.util.Map<String, Long> snapshot = new java.util.LinkedHashMap<>();
        counters.forEach((key, adder) -> snapshot.put(key, adder.sum()));
        return java.util.Map.copyOf(snapshot);
    }

    public double averageLatency(String name) {
        LongAdder sum = latencySum.get(name);
        LongAdder count = latencyCount.get(name);
        if (sum == null || count == null || count.sum() == 0) {
            return 0.0;
        }
        return (double) sum.sum() / count.sum();
    }

    /** 某延迟指标的样本数；0 表示从未记录过成功耗时（区别于“平均 0ms”）。 */
    public long latencySampleCount(String name) {
        LongAdder count = latencyCount.get(name);
        return count == null ? 0L : count.sum();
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