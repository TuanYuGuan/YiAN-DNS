package com.example.dns.cache;

import com.example.dns.api.DnsResponse;

public interface DnsCache {

    DnsResponse get(String key);

    void put(String key, DnsResponse response, long ttlSeconds);

    void evict(String key);

    void clear();

    long size();

    /** 命中/未命中统计快照；未实现统计的缓存返回 {@link CacheStatsSnapshot#EMPTY}。 */
    default CacheStatsSnapshot stats() {
        return CacheStatsSnapshot.EMPTY;
    }
}