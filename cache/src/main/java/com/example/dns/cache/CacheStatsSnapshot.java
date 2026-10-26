package com.example.dns.cache;

/**
 * 缓存运行统计快照：命中/未命中/淘汰/容量与命中率。
 */
public record CacheStatsSnapshot(
        long hits,
        long misses,
        long evictions,
        long size
) {

    public static final CacheStatsSnapshot EMPTY = new CacheStatsSnapshot(0, 0, 0, 0);

    public double hitRate() {
        long total = hits + misses;
        return total == 0 ? 0.0 : (double) hits / total;
    }

    @Override
    public String toString() {
        return "CacheStats{hits=" + hits + ", misses=" + misses
                + ", evictions=" + evictions + ", size=" + size
                + ", hitRate=" + String.format("%.2f%%", hitRate() * 100) + "}";
    }
}