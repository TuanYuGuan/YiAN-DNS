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
import com.example.dns.api.RecordType;
import com.example.dns.api.ResolvedRecord;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CachingDnsCacheProvider 单测：请求级寻址、命中标志、负缓存、错误码过滤、失效。
 */
class CachingDnsCacheProviderTest {

    private static DnsRequest request(String id, String qname) {
        return new DnsRequest(id, "127.0.0.1", qname, RecordType.A,
                true, System.currentTimeMillis(), new byte[12]);
    }

    private static DnsResponse noerror(String requestId) {
        return new DnsResponse(requestId, DnsErrorCode.NOERROR,
                List.of(new ResolvedRecord("a.test.", RecordType.A, 60, "9.9.9.9")),
                false, "8.8.8.8:53", 7);
    }

    @Test
    void hitReturnsCurrentRequestIdAndFromCacheFlag() {
        CachingDnsCacheProvider provider = CachingDnsCacheProvider.caffeine(100, 300, 300);
        DnsRequest first = request("req-1", "a.test");
        provider.put(first, noerror("req-1"), null);

        DnsRequest second = request("req-2", "a.test");
        Optional<DnsResponse> hit = provider.get(second);

        assertTrue(hit.isPresent());
        assertEquals("req-2", hit.get().requestId(), "命中应回填当前请求 id");
        assertTrue(hit.get().fromCache());
        assertEquals("9.9.9.9", hit.get().answers().getFirst().value());
    }

    @Test
    void missReturnsEmpty() {
        CachingDnsCacheProvider provider = CachingDnsCacheProvider.caffeine(100, 300, 300);
        assertTrue(provider.get(request("r", "absent.test")).isEmpty());
    }

    @Test
    void nxdomainIsCachedAsNegativeEntry() {
        CachingDnsCacheProvider provider = CachingDnsCacheProvider.caffeine(100, 300, 300);
        DnsRequest req = request("r1", "nx.test");
        provider.put(req, new DnsResponse("r1", DnsErrorCode.NXDOMAIN,
                List.of(), false, "8.8.8.8:53", 3), null);

        Optional<DnsResponse> hit = provider.get(request("r2", "nx.test"));
        assertTrue(hit.isPresent(), "NXDOMAIN 应被负缓存");
        assertEquals(DnsErrorCode.NXDOMAIN, hit.get().rcode());
        assertTrue(hit.get().answers().isEmpty());
    }

    @Test
    void transientErrorsAreNotCached() {
        CachingDnsCacheProvider provider = CachingDnsCacheProvider.caffeine(100, 300, 300);
        DnsRequest req = request("r1", "fail.test");
        provider.put(req, new DnsResponse("r1", DnsErrorCode.SERVFAIL,
                List.of(), false, "8.8.8.8:53", 3), null);
        provider.put(request("r2", "refused.test"),
                DnsResponse.error("r2", DnsErrorCode.REFUSED), null);
        provider.put(request("r3", "timeout.test"),
                DnsResponse.error("r3", DnsErrorCode.UPSTREAM_TIMEOUT), null);

        assertTrue(provider.get(req).isEmpty(), "SERVFAIL 不应缓存");
        assertTrue(provider.get(request("r2", "refused.test")).isEmpty(), "REFUSED 不应缓存");
        assertTrue(provider.get(request("r3", "timeout.test")).isEmpty(), "超时不应缓存");
    }

    @Test
    void keyUsesNormalizedQname() {
        CachingDnsCacheProvider provider = CachingDnsCacheProvider.caffeine(100, 300, 300);
        provider.put(request("r1", "Mixed.Case.Test."), noerror("r1"), null);

        assertTrue(provider.get(request("r2", "mixed.case.test")).isPresent(),
                "键应按 normalizedQname 归一（大小写/尾点不敏感）");
    }

    @Test
    void invalidateRemovesSingleEntry() {
        CachingDnsCacheProvider provider = CachingDnsCacheProvider.caffeine(100, 300, 300);
        provider.put(request("r1", "a.test"), noerror("r1"), null);
        provider.put(request("r2", "b.test"), noerror("r2"), null);

        provider.invalidate(request("r3", "a.test"));

        assertTrue(provider.get(request("r4", "a.test")).isEmpty());
        assertTrue(provider.get(request("r5", "b.test")).isPresent());
    }

    @Test
    void clearRemovesAll() {
        CachingDnsCacheProvider provider = CachingDnsCacheProvider.caffeine(100, 300, 300);
        provider.put(request("r1", "a.test"), noerror("r1"), null);
        provider.put(request("r2", "b.test"), noerror("r2"), null);

        provider.clear();

        assertTrue(provider.get(request("r3", "a.test")).isEmpty());
        assertTrue(provider.get(request("r4", "b.test")).isEmpty());
        assertEquals(0, provider.stats().size());
    }

    @Test
    void statsExposesEngineCounters() {
        CachingDnsCacheProvider provider = CachingDnsCacheProvider.caffeine(100, 300, 300);
        provider.put(request("r1", "a.test"), noerror("r1"), null);
        provider.get(request("r2", "a.test"));
        provider.get(request("r3", "absent.test"));

        CacheStatsSnapshot stats = provider.stats();
        assertEquals(1, stats.hits());
        assertEquals(1, stats.misses());
        assertFalse(stats.toString().isBlank());
    }
}