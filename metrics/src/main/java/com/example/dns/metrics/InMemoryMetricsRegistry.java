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