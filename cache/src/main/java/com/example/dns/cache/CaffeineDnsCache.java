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

package com.example.dns.cache;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsResponse;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;


/**
 * Caffeine 缓存引擎（DnsCache 实现）：
 * <ul>
 *   <li>TTL 过期：per-entry 过期时间（Expiry 接口），get 时惰性失效 + Caffeine 后台清理</li>
 *   <li>负缓存：NXDOMAIN 响应在未显式给出 TTL 时使用 negativeTtlSeconds</li>
 *   <li>容量上限：maximumSize（W-TinyLFU 淘汰，优于纯 LRU）</li>
 *   <li>统计：recordStats 命中/未命中/淘汰计数（LongAdder，线程安全）</li>
 * </ul>
 * 并发安全：Caffeine 内部分段 ConcurrentHashMap，读无锁，写分段；本类无自身可变状态。
 */
public final class CaffeineDnsCache implements DnsCache {

    public static final long DEFAULT_TTL_SECONDS = 300;
    public static final long DEFAULT_NEGATIVE_TTL_SECONDS = 300;

    private final Cache<String, CacheEntry> cache;
    private final long defaultTtlSeconds;
    private final long negativeTtlSeconds;
    private final long minTtlSeconds;
    private final long maxTtlSeconds;

    public CaffeineDnsCache(int maxEntries, long defaultTtlSeconds) {
        this(maxEntries, defaultTtlSeconds, DEFAULT_NEGATIVE_TTL_SECONDS);
    }

    public CaffeineDnsCache(int maxEntries, long defaultTtlSeconds, long negativeTtlSeconds) {
        this(maxEntries, defaultTtlSeconds, negativeTtlSeconds, 0, 0);
    }

    /**
     * @param minTtlSeconds TTL 下限（秒），小于该值的应答按该值缓存；0 表示不限制
     * @param maxTtlSeconds TTL 上限（秒），大于该值的应答截断缓存；0 表示不限制
     */
    public CaffeineDnsCache(int maxEntries, long defaultTtlSeconds, long negativeTtlSeconds,
                            long minTtlSeconds, long maxTtlSeconds) {
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries 必须为正数");
        }
        this.defaultTtlSeconds = defaultTtlSeconds > 0 ? defaultTtlSeconds : DEFAULT_TTL_SECONDS;
        this.negativeTtlSeconds = negativeTtlSeconds > 0
                ? negativeTtlSeconds : DEFAULT_NEGATIVE_TTL_SECONDS;
        this.minTtlSeconds = Math.max(0, minTtlSeconds);
        this.maxTtlSeconds = Math.max(0, maxTtlSeconds);
        this.cache = Caffeine.newBuilder()
                .maximumSize(maxEntries)
                .expireAfter(new Expiry<String, CacheEntry>() {
                    @Override
                    public long expireAfterCreate(String key, CacheEntry entry, long now) {
                        return entry.remainingNanos(System.currentTimeMillis());
                    }

                    @Override
                    public long expireAfterUpdate(String key, CacheEntry entry,
                                                  long currentTime, long currentDuration) {
                        return entry.remainingNanos(System.currentTimeMillis());
                    }

                    @Override
                    public long expireAfterRead(String key, CacheEntry entry,
                                                long currentTime, long currentDuration) {
                        return currentDuration;
                    }
                })
                .recordStats()
                .build();
    }

    @Override
    public DnsResponse get(String key) {
        CacheEntry entry = cache.getIfPresent(key);
        return entry == null ? null : entry.response();
    }

    @Override
    public void put(String key, DnsResponse response, long ttlSeconds) {
        long ttl = ttlSeconds > 0
                ? ttlSeconds
                : (isNegative(response) ? negativeTtlSeconds : defaultTtlSeconds);
        if (maxTtlSeconds > 0 && ttl > maxTtlSeconds) {
            ttl = maxTtlSeconds;
        }
        if (minTtlSeconds > 0 && ttl < minTtlSeconds) {
            ttl = minTtlSeconds;
        }
        long expiresAt = System.currentTimeMillis() + ttl * 1000;
        cache.put(key, new CacheEntry(response, expiresAt));
    }

    @Override
    public void evict(String key) {
        cache.invalidate(key);
    }

    @Override
    public void clear() {
        cache.invalidateAll();
    }

    @Override
    public long size() {
        cache.cleanUp();
        return cache.estimatedSize();
    }

    @Override
    public CacheStatsSnapshot stats() {
        var s = cache.stats();
        cache.cleanUp();
        return new CacheStatsSnapshot(
                s.hitCount(), s.missCount(), s.evictionCount(), cache.estimatedSize());
    }

    /** NXDOMAIN 属负缓存场景；调用方未给 TTL 时走 negativeTtlSeconds。 */
    private boolean isNegative(DnsResponse response) {
        return response.rcode() == DnsErrorCode.NXDOMAIN;
    }

    public long defaultTtlSeconds() {
        return defaultTtlSeconds;
    }

    public long negativeTtlSeconds() {
        return negativeTtlSeconds;
    }

}