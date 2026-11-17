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
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CaffeineDnsCache 单测：TTL 过期、负缓存 TTL、容量上限、命中统计、并发安全。
 */
class CaffeineDnsCacheTest {

    private static DnsResponse noerror(String id) {
        return new DnsResponse(id, DnsErrorCode.NOERROR,
                List.of(new ResolvedRecord("a.test.", RecordType.A, 60, "1.2.3.4")),
                false, "8.8.8.8:53", 5);
    }

    private static DnsResponse nxdomain(String id) {
        return new DnsResponse(id, DnsErrorCode.NXDOMAIN, List.of(), false, "8.8.8.8:53", 5);
    }

    @Test
    void putThenGetIsHit() {
        CaffeineDnsCache cache = new CaffeineDnsCache(100, 300);
        cache.put("a.test|A", noerror("r1"), 60);

        DnsResponse hit = cache.get("a.test|A");
        assertEquals(DnsErrorCode.NOERROR, hit.rcode());
        CacheStatsSnapshot stats = cache.stats();
        assertEquals(1, stats.hits());
        assertEquals(0, stats.misses());
        assertEquals(1.0, stats.hitRate(), 0.0001);
    }

    @Test
    void missIsCounted() {
        CaffeineDnsCache cache = new CaffeineDnsCache(100, 300);
        assertNull(cache.get("missing|A"));
        CacheStatsSnapshot stats = cache.stats();
        assertEquals(0, stats.hits());
        assertEquals(1, stats.misses());
        assertEquals(0.0, stats.hitRate(), 0.0001);
    }

    @Test
    void maxTtlClampsLongTtl() throws InterruptedException {
        CaffeineDnsCache cache = new CaffeineDnsCache(100, 300, 60, 0, 1);
        cache.put("a.test|A", noerror("r1"), 60);
        assertEquals(DnsErrorCode.NOERROR, cache.get("a.test|A").rcode());

        Thread.sleep(1_200);
        assertNull(cache.get("a.test|A"), "超过最大 TTL 的条目应被截断为 1 秒后过期");
    }

    @Test
    void minTtlPromotesShortTtl() throws InterruptedException {
        CaffeineDnsCache cache = new CaffeineDnsCache(100, 300, 60, 2, 0);
        cache.put("a.test|A", noerror("r1"), 1);

        Thread.sleep(1_100);
        assertEquals(DnsErrorCode.NOERROR, cache.get("a.test|A").rcode(),
                "低于最小 TTL 的条目应被提升为 2 秒");
    }

    @Test
    void entryExpiresAfterTtl() throws InterruptedException {
        CaffeineDnsCache cache = new CaffeineDnsCache(100, 300);
        cache.put("a.test|A", noerror("r1"), 1);
        assertEquals(DnsErrorCode.NOERROR, cache.get("a.test|A").rcode());

        Thread.sleep(1_100);
        assertNull(cache.get("a.test|A"));
    }

    @Test
    void nxdomainUsesNegativeTtlWhenTtlNotGiven() throws InterruptedException {
        CaffeineDnsCache cache = new CaffeineDnsCache(100, 3_600, 1);
        cache.put("nx.test|A", nxdomain("r1"), -1);
        cache.put("ok.test|A", noerror("r2"), -1);

        Thread.sleep(1_100);

        assertNull(cache.get("nx.test|A"), "NXDOMAIN 应按负 TTL（1s）过期");
        assertEquals(DnsErrorCode.NOERROR, cache.get("ok.test|A").rcode(),
                "NOERROR 应按默认 TTL（3600s）仍然命中");
    }

    @Test
    void negativeTtlIsUsedWhenTtlEqualsZero() {
        CaffeineDnsCache cache = new CaffeineDnsCache(100, 300, 300);
        cache.put("nx.test|A", nxdomain("r1"), 0);
        assertEquals(DnsErrorCode.NXDOMAIN, cache.get("nx.test|A").rcode());
    }

    @Test
    void respectsMaximumSize() throws InterruptedException {
        CaffeineDnsCache cache = new CaffeineDnsCache(10, 300);
        for (int i = 0; i < 200; i++) {
            cache.put("key-" + i + "|A", noerror("r" + i), 300);
        }
        long size = -1;
        for (int i = 0; i < 50 && size > 10; i++) {
            Thread.sleep(20);
            size = cache.size();
        }
        assertTrue(size <= 10, "容量上限应为 10，实际 " + size);
    }

    @Test
    void evictAndClear() {
        CaffeineDnsCache cache = new CaffeineDnsCache(100, 300);
        cache.put("a.test|A", noerror("r1"), 60);
        cache.put("b.test|A", noerror("r2"), 60);

        cache.evict("a.test|A");
        assertNull(cache.get("a.test|A"));
        assertEquals(DnsErrorCode.NOERROR, cache.get("b.test|A").rcode());

        cache.clear();
        assertNull(cache.get("b.test|A"));
        assertEquals(0, cache.size());
    }

    @Test
    void concurrentAccessIsSafe() throws Exception {
        CaffeineDnsCache cache = new CaffeineDnsCache(500, 300);
        int threads = 8;
        int opsPerThread = 500;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch done = new CountDownLatch(threads);
        try {
            for (int t = 0; t < threads; t++) {
                final int tid = t;
                pool.execute(() -> {
                    try {
                        for (int i = 0; i < opsPerThread; i++) {
                            String key = "host-" + ((tid * opsPerThread + i) % 200) + "|A";
                            cache.put(key, noerror("r"), 60);
                            cache.get(key);
                        }
                    } finally {
                        done.countDown();
                    }
                });
            }
            assertTrue(done.await(10, TimeUnit.SECONDS), "并发任务应按时完成");
        } finally {
            pool.shutdownNow();
        }
        CacheStatsSnapshot stats = cache.stats();
        assertTrue(stats.hits() > 0, "并发读应产生命中");
        assertTrue(cache.size() <= 500);
    }
}