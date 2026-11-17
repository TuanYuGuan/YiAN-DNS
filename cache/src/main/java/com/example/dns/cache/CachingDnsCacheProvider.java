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
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.plugin.DnsCacheProvider;

import java.time.Duration;
import java.util.Optional;

/**
 * DnsCacheProvider 接口实现：把 {@link DnsCache} 引擎包装为按 DnsRequest 寻址的缓存服务。
 * <ul>
 *   <li>缓存键：normalizedQname + "|" + qtype（与 DnsHandlerPipeline 一致）</li>
 *   <li>负缓存：NXDOMAIN 按引擎的 negativeTtl 存储（ttl 未显式给出时）</li>
 *   <li>不可缓存：SERVFAIL/REFUSED/FORMERR/NOTIMP/UPSTREAM 系/FILTERED/INTERNAL
 *       （防止把临时故障固化）</li>
 *   <li>命中时重写 requestId 为当前请求、fromCache=true，供流水线直接回包</li>
 * </ul>
 */
public final class CachingDnsCacheProvider implements DnsCacheProvider {

    public static final String NAME = "caffeine-cache-provider";

    private final DnsCache cache;

    public CachingDnsCacheProvider(DnsCache cache) {
        this.cache = cache;
    }

    /** 默认构造：Caffeine 引擎 + 默认 TTL/负 TTL。 */
    public static CachingDnsCacheProvider caffeine(int maxEntries, long defaultTtlSeconds,
                                                   long negativeTtlSeconds) {
        return new CachingDnsCacheProvider(
                new CaffeineDnsCache(maxEntries, defaultTtlSeconds, negativeTtlSeconds));
    }

    /** 带 TTL 上下限的构造：minTtlSeconds/maxTtlSeconds 为 0 表示不限制。 */
    public static CachingDnsCacheProvider caffeine(int maxEntries, long defaultTtlSeconds,
                                                   long negativeTtlSeconds,
                                                   long minTtlSeconds, long maxTtlSeconds) {
        return new CachingDnsCacheProvider(
                new CaffeineDnsCache(maxEntries, defaultTtlSeconds, negativeTtlSeconds,
                        minTtlSeconds, maxTtlSeconds));
    }

    /** 频率感知引擎：按域名访问频率在 [2/3, 1.75] 区间浮动 TTL。 */
    public static CachingDnsCacheProvider frequency(int maxEntries, long defaultTtlSeconds,
                                                    long negativeTtlSeconds,
                                                    long minCacheTime, long maxCacheTime) {
        return new CachingDnsCacheProvider(
                new FrequencyAwareCache(maxEntries, defaultTtlSeconds, negativeTtlSeconds,
                        minCacheTime, maxCacheTime));
    }

    public DnsCache engine() {
        return cache;
    }

    @Override
    public Optional<DnsResponse> get(DnsRequest request) {
        DnsResponse cached = cache.get(key(request));
        if (cached == null) {
            return Optional.empty();
        }
        return Optional.of(new DnsResponse(
                request.id(), cached.rcode(), cached.answers(),
                true, cached.upstreamAddress(), 0));
    }

    @Override
    public void put(DnsRequest request, DnsResponse response, Duration ttl) {
        if (response == null || !isCacheable(response.rcode())) {
            return;
        }
        long ttlSeconds;
        if (ttl != null && !ttl.isZero() && !ttl.isNegative()) {
            ttlSeconds = ttl.toSeconds();
        } else {
            ttlSeconds = -1;
        }
        cache.put(key(request), response, ttlSeconds);
    }

    @Override
    public void invalidate(DnsRequest request) {
        cache.evict(key(request));
    }

    @Override
    public void clear() {
        cache.clear();
    }

    public CacheStatsSnapshot stats() {
        return cache.stats();
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getVersion() {
        return "0.1.0";
    }

    @Override
    public String getDescription() {
        return "基于 DnsCache 引擎的按请求缓存提供者（TTL/负缓存/统计）";
    }

    static String key(DnsRequest request) {
        return request.normalizedQname() + "|" + request.qtype().name();
    }

    /** NOERROR 与 NXDOMAIN 可缓存；其余错误码视为瞬态，不缓存。 */
    private boolean isCacheable(DnsErrorCode rcode) {
        return switch (rcode) {
            case NOERROR, NXDOMAIN -> true;
            default -> false;
        };
    }
}