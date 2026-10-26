package com.example.dns.cache;

import com.example.dns.api.DnsResponse;

public record CacheEntry(DnsResponse response, long expiresAtEpochMs) {

    public boolean isExpired(long nowEpochMs) {
        return nowEpochMs >= expiresAtEpochMs;
    }

    /** 距过期剩余时长（纳秒），供 Caffeine Expiry 计算 per-entry 过期。 */
    public long remainingNanos(long nowEpochMs) {
        long remainingMs = expiresAtEpochMs - nowEpochMs;
        return Math.max(remainingMs, 0) * 1_000_000L;
    }
}