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

package com.example.dns.metrics.performance;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongSupplier;

/**
 * 多维度延迟直方图管理器。
 *
 * <p>固定维度：整体、缓存命中、缓存未命中；动态维度：按上游节点（{@code upstream:host:port}）。
 * 每个维度各自维护一份 60 秒滑动直方图，互不影响。缓存命中时不记录上游维度，
 * 避免把"命中缓存"的耗时错误归因到某个上游节点。</p>
 */
public final class LatencyMetrics {

    public static final String OVERALL = "overall";
    public static final String CACHE_HIT = "cacheHit";
    public static final String CACHE_MISS = "cacheMiss";
    public static final String UPSTREAM_PREFIX = "upstream:";

    /** 上游维度上限，防止异常/高基数上游地址撑大内存；超限后统一归入 upstream:other。 */
    private static final int MAX_UPSTREAM_DIMENSIONS = 64;
    private static final String UPSTREAM_OTHER = UPSTREAM_PREFIX + "other";

    private final LongSupplier nanoClock;
    private final Map<String, SlidingLatencyHistogram> dimensions = new ConcurrentHashMap<>();
    private final AtomicInteger upstreamDimensions = new AtomicInteger();

    public LatencyMetrics(LongSupplier nanoClock) {
        this.nanoClock = nanoClock;
        dimensions.put(OVERALL, new SlidingLatencyHistogram(nanoClock));
        dimensions.put(CACHE_HIT, new SlidingLatencyHistogram(nanoClock));
        dimensions.put(CACHE_MISS, new SlidingLatencyHistogram(nanoClock));
    }

    /**
     * 记录一次端到端耗时（纳秒）。
     *
     * @param elapsedNanos    入口接收至响应编码完成的总耗时
     * @param cacheHit        本次是否命中缓存
     * @param upstreamAddress 实际返回结果的上游节点；缓存命中或未知时可为 null
     */
    public void record(long elapsedNanos, boolean cacheHit, String upstreamAddress) {
        dimensions.get(OVERALL).recordNanos(elapsedNanos);
        if (cacheHit) {
            dimensions.get(CACHE_HIT).recordNanos(elapsedNanos);
            return;
        }
        dimensions.get(CACHE_MISS).recordNanos(elapsedNanos);
        if (upstreamAddress != null && !upstreamAddress.isBlank()) {
            String key = upstreamKey(upstreamAddress);
            dimensions.computeIfAbsent(key, k -> {
                if (k.startsWith(UPSTREAM_PREFIX) && !UPSTREAM_OTHER.equals(k)) {
                    upstreamDimensions.incrementAndGet();
                }
                return new SlidingLatencyHistogram(nanoClock);
            }).recordNanos(elapsedNanos);
        }
    }

    /** 清空全部维度（含动态上游维度）并复位维度计数（管理端"清除统计数据"）。 */
    public void clear() {
        dimensions.get(OVERALL).clear();
        dimensions.get(CACHE_HIT).clear();
        dimensions.get(CACHE_MISS).clear();
        dimensions.keySet().removeIf(key -> key.startsWith(UPSTREAM_PREFIX));
        upstreamDimensions.set(0);
    }

    public LatencySnapshot snapshot() {
        return snapshot(nanoClock.getAsLong() / 1_000_000_000L);
    }

    /** 使用指定快照时间基准读取所有维度分位数，保证与失败率窗口同秒。 */
    public LatencySnapshot snapshot(long nowSecond) {
        Map<String, LatencyPercentiles> upstreams = new LinkedHashMap<>();
        for (Map.Entry<String, SlidingLatencyHistogram> entry : dimensions.entrySet()) {
            String key = entry.getKey();
            if (key.startsWith(UPSTREAM_PREFIX)) {
                upstreams.put(key.substring(UPSTREAM_PREFIX.length()),
                        entry.getValue().percentiles(nowSecond));
            }
        }
        return new LatencySnapshot(
                dimensions.get(OVERALL).percentiles(nowSecond),
                dimensions.get(CACHE_HIT).percentiles(nowSecond),
                dimensions.get(CACHE_MISS).percentiles(nowSecond),
                upstreams);
    }

    private String upstreamKey(String upstreamAddress) {
        String normalized = UPSTREAM_PREFIX + upstreamAddress;
        if (upstreamDimensions.get() < MAX_UPSTREAM_DIMENSIONS || dimensions.containsKey(normalized)) {
            return normalized;
        }
        return UPSTREAM_OTHER;
    }
}