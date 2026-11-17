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
import com.example.dns.api.RecordType;
import com.example.dns.api.ResolvedRecord;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * FrequencyAwareCache 单测：倍率边界、用户边界、浮动开关、负缓存、去重、采样淘汰、惰性过期。
 */
class FrequencyAwareCacheTest {

    private static DnsResponse noerror(int ttl) {
        return new DnsResponse("r", DnsErrorCode.NOERROR,
                List.of(new ResolvedRecord("a.test.", RecordType.A, ttl, "9.9.9.9")),
                false, "8.8.8.8:53", 1);
    }

    private static DnsResponse nxdomain() {
        return new DnsResponse("r", DnsErrorCode.NXDOMAIN,
                List.of(), false, "8.8.8.8:53", 1);
    }

    @Test
    void zeroFrequencyWithoutBoundsUsesTwoThirds() {
        FrequencyAwareCache cache = new FrequencyAwareCache(100, 300, 60, 0, 0);

        assertEquals(40L, cache.computeTtlSeconds("cold|A", noerror(60), 60),
                "f=0 时 60s 基础 TTL × 2/3 = 40s");
    }

    @Test
    void highFrequencyWithoutBoundsApproachesUpperMultiplier() {
        FrequencyAwareCache cache = new FrequencyAwareCache(100, 300, 60, 0, 0);
        cache.seedFrequency("hot|A", 1_000_000.0);

        assertEquals(525L, cache.computeTtlSeconds("hot|A", noerror(300), -1),
                "f 极大时 300s 基础 TTL × 1.75 ≈ 525s");
    }

    @Test
    void userBoundsTruncateAndLiftDynamicTtl() {
        FrequencyAwareCache bounded = new FrequencyAwareCache(100, 300, 60, 120, 150);
        assertEquals(120L, bounded.computeTtlSeconds("cold|A", noerror(60), 60),
                "动态值 40s 低于 minCacheTime=120s 应被提升");

        FrequencyAwareCache capped = new FrequencyAwareCache(100, 300, 60, 0, 50);
        capped.seedFrequency("hot|A", 1_000_000.0);
        assertEquals(50L, capped.computeTtlSeconds("hot|A", noerror(300), -1),
                "动态值 525s 高于 maxCacheTime=50s 应被截断");
    }

    @Test
    void minCacheTimeBelowThirtyDisablesDynamicTtl() {
        FrequencyAwareCache cache = new FrequencyAwareCache(100, 300, 60, 20, 0);
        assertFalse(cache.dynamicEnabled(), "minCacheTime=20 < 30 应关闭动态浮动");
        cache.seedFrequency("hot|A", 1_000_000.0);

        assertEquals(300L, cache.computeTtlSeconds("hot|A", noerror(300), -1),
                "关闭浮动后直接使用 ttlBase，不受高频倍率影响");
    }

    @Test
    void disabledDynamicStillAppliesUserBounds() {
        FrequencyAwareCache cache = new FrequencyAwareCache(100, 300, 60, 20, 250);
        assertFalse(cache.dynamicEnabled());

        assertEquals(250L, cache.computeTtlSeconds("a|A", noerror(300), 300),
                "关闭浮动后仍按 maxCacheTime=250s 截断");
    }

    @Test
    void negativeCacheIgnoresFrequencyMultiplier() {
        FrequencyAwareCache cache = new FrequencyAwareCache(100, 300, 60, 0, 0);
        cache.seedFrequency("nx|A", 1_000_000.0);

        assertEquals(60L, cache.computeTtlSeconds("nx|A", nxdomain(), -1),
                "NXDOMAIN 固定使用 negativeTtl=60s");
    }

    @Test
    void negativeCacheIsNotLiftedByMinCacheTime() {
        FrequencyAwareCache cache = new FrequencyAwareCache(100, 300, 60, 120, 300);

        assertEquals(60L, cache.computeTtlSeconds("nx|A", nxdomain(), -1),
                "负缓存不得被 minCacheTime=120s 提升");
    }

    @Test
    void nullKeyIsTreatedAsMiss() {
        FrequencyAwareCache cache = new FrequencyAwareCache(10, 300, 60, 0, 0);

        assertNull(cache.get(null));
        assertEquals(1, cache.stats().misses());
    }

    @Test
    void concurrentLoadsForSameKeyAreDeduplicated() throws Exception {
        FrequencyAwareCache cache = new FrequencyAwareCache(100, 300, 60, 0, 0);
        AtomicInteger loads = new AtomicInteger();
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch go = new CountDownLatch(1);
        Supplier<DnsResponse> loader = () -> {
            loads.incrementAndGet();
            try {
                Thread.sleep(120);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return noerror(60);
        };

        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<DnsResponse> first = pool.submit(() -> {
                ready.countDown();
                go.await();
                return cache.getOrLoad("dup|A", 60, loader);
            });
            Future<DnsResponse> second = pool.submit(() -> {
                ready.countDown();
                go.await();
                return cache.getOrLoad("dup|A", 60, loader);
            });
            assertTrue(ready.await(2, TimeUnit.SECONDS));
            go.countDown();

            assertNotNull(first.get(5, TimeUnit.SECONDS));
            assertNotNull(second.get(5, TimeUnit.SECONDS));
            assertEquals(1, loads.get(), "同 key 并发回源只应执行一次 loader");
            assertEquals(1, cache.size());
            assertEquals(1, cache.stats().misses(), "等待者不应重复累计 misses");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void failedLoadDoesNotInflateMissesOrFrequency() {
        FrequencyAwareCache cache = new FrequencyAwareCache(100, 300, 60, 0, 0);
        Supplier<DnsResponse> failing = () -> {
            throw new IllegalStateException("upstream timeout");
        };

        for (int i = 0; i < 5; i++) {
            try {
                cache.getOrLoad("fail|A", 60, failing);
            } catch (IllegalStateException ignored) {
                // 预期失败
            }
        }

        assertEquals(0, cache.stats().misses(), "失败回源不应累计 misses");
        assertEquals(0.0, cache.frequencyOf("fail|A"), 1e-9,
                "失败回源不应抬高频率");
    }

    @Test
    void backwardClockDoesNotDiscardFrequencyUpdate() {
        AtomicLong now = new AtomicLong(10_000_000_000L);
        FrequencyAwareCache cache = new FrequencyAwareCache(
                10, 300, 60, 0, 0, 100, now::get);

        assertNull(cache.get("clock|A"));
        assertEquals(1.0, cache.frequencyOf("clock|A"), 1e-9);

        now.set(5_000_000_000L);
        assertNull(cache.get("clock|A"));

        assertEquals(2.0, cache.frequencyOf("clock|A"), 1e-9,
                "时间倒流时 CAS 不得丢弃已加入的频次");
    }

    @Test
    void samplingEvictionKeepsFrequentlyUsedEntry() {
        FrequencyAwareCache cache = new FrequencyAwareCache(3, 300, 60, 0, 0);
        cache.put("a|A", noerror(60), 60);
        cache.put("b|A", noerror(60), 60);
        cache.put("c|A", noerror(60), 60);
        for (int i = 0; i < 20; i++) {
            assertNotNull(cache.get("a|A"));
        }

        cache.put("d|A", noerror(60), 60);

        assertEquals(3, cache.size(), "容量超限后应淘汰至 maxEntries");
        assertEquals(1, cache.stats().evictions(), "应记录一次采样淘汰");
        assertNotNull(cache.get("a|A"), "访问分数高的条目不应被淘汰");
    }

    @Test
    void accessScoreIsDecayedToBoundedSteadyState() {
        FrequencyAwareCache cache = new FrequencyAwareCache(10, 300, 60, 0, 0);
        cache.put("a|A", noerror(60), 60);
        for (int i = 0; i < 500; i++) {
            assertNotNull(cache.get("a|A"));
        }

        double score = cache.accessScoreOf("a|A");
        assertTrue(score <= 100.1, "访问分数应衰减收敛，避免长期运行后无上限增长");
        assertTrue(score >= 99.0, "500 次访问后应接近稳态上限 100");
    }

    @Test
    void expiredEntryIsRemovedLazilyWithMonotonicNanos() {
        AtomicLong now = new AtomicLong(0L);
        FrequencyAwareCache cache = new FrequencyAwareCache(
                10, 300, 60, 0, 0, 100, now::get);
        cache.put("x|A", noerror(60), 60);

        now.set(39_000_000_000L);
        assertNotNull(cache.get("x|A"));
        now.set(40_000_000_000L);
        assertNull(cache.get("x|A"), "到达 expiresAtNanos 后读取应判定过期");
        assertEquals(0, cache.size(), "过期条目应被惰性删除");

        now.set(30_000_000_000L);
        assertNull(cache.get("x|A"), "时钟回拨不得复活已删除条目");
    }

    @Test
    void statsExposeHitsMissesEvictionsAndSize() {
        FrequencyAwareCache cache = new FrequencyAwareCache(10, 300, 60, 0, 0);
        cache.put("s|A", noerror(60), 60);

        assertNotNull(cache.get("s|A"));
        assertNull(cache.get("absent|A"));

        CacheStatsSnapshot stats = cache.stats();
        assertEquals(1, stats.hits());
        assertEquals(1, stats.misses());
        assertEquals(0, stats.evictions());
        assertEquals(1, stats.size());
        assertEquals(0.5, stats.hitRate(), 1e-9);
    }
}