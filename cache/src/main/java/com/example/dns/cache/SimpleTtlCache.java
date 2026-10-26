package com.example.dns.cache;

import com.example.dns.api.DnsResponse;

import java.util.concurrent.ConcurrentHashMap;

public final class SimpleTtlCache implements DnsCache {

    private final ConcurrentHashMap<String, CacheEntry> store = new ConcurrentHashMap<>();
    private final int maxEntries;
    private final long defaultTtlSeconds;

    public SimpleTtlCache(int maxEntries, long defaultTtlSeconds) {
        this.maxEntries = maxEntries;
        this.defaultTtlSeconds = defaultTtlSeconds;
    }

    @Override
    public DnsResponse get(String key) {
        long now = System.currentTimeMillis();
        CacheEntry entry = store.get(key);
        if (entry == null) {
            return null;
        }
        if (entry.isExpired(now)) {
            store.remove(key, entry);
            return null;
        }
        return entry.response();
    }

    @Override
    public void put(String key, DnsResponse response, long ttlSeconds) {
        if (store.size() >= maxEntries) {
            purgeExpired();
        }
        long ttl = ttlSeconds > 0 ? ttlSeconds : defaultTtlSeconds;
        store.put(key, new CacheEntry(response, System.currentTimeMillis() + ttl * 1000));
    }

    @Override
    public void evict(String key) {
        store.remove(key);
    }

    @Override
    public void clear() {
        store.clear();
    }

    @Override
    public long size() {
        return store.size();
    }

    private void purgeExpired() {
        long now = System.currentTimeMillis();
        store.entrySet().removeIf(e -> e.getValue().isExpired(now));
    }
}