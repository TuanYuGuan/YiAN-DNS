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

package com.example.dns.upstream.routing;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 倒序后缀匹配树（Reverse Suffix Trie）匹配语义与并发替换验证。
 */
class DomainMatcherTest {

    private static DomainRoutingRule rule(String pattern, String address) {
        return DomainRoutingRule.of(pattern, address, 2_000);
    }

    private static String matchedAddress(DomainMatcher matcher, String qname) {
        DomainRoutingRule hit = matcher.match(qname);
        return hit == null ? null : hit.endpoint().address();
    }

    @Test
    void 精确规则全等命中且大小写尾点无关() {
        DomainMatcher matcher = DomainMatcher.build(List.of(
                rule("www.a.com", "192.0.2.1")));
        assertEquals("192.0.2.1", matchedAddress(matcher, "www.a.com"));
        assertEquals("192.0.2.1", matchedAddress(matcher, "WWW.A.COM"));
        assertEquals("192.0.2.1", matchedAddress(matcher, "www.a.com."));
        assertNull(matchedAddress(matcher, "x.www.a.com"));
        assertNull(matchedAddress(matcher, "a.com"));
    }

    @Test
    void 通配规则命中任意层级子域但不含父域自身() {
        DomainMatcher matcher = DomainMatcher.build(List.of(
                rule("*.b.com", "192.0.2.2")));
        assertEquals("192.0.2.2", matchedAddress(matcher, "x.b.com"));
        assertEquals("192.0.2.2", matchedAddress(matcher, "x.y.b.com"));
        assertEquals("192.0.2.2", matchedAddress(matcher, "DEEP.NESTED.B.COM."));
        assertNull(matchedAddress(matcher, "b.com"), "*.b.com 不得命中父域自身");
        assertNull(matchedAddress(matcher, "bcom"));
        assertNull(matchedAddress(matcher, "xb.com"));
    }

    @Test
    void 未命中返回null() {
        DomainMatcher matcher = DomainMatcher.build(List.of(
                rule("www.a.com", "192.0.2.1"),
                rule("*.b.com", "192.0.2.2")));
        assertNull(matchedAddress(matcher, "c.com"));
        assertNull(matchedAddress(matcher, "www.b.com.x"));
        assertNull(matchedAddress(matcher, ""));
        assertNull(DomainMatcher.empty().match("www.a.com"));
    }

    @Test
    void 精确优先于通配且最深通配优先() {
        DomainMatcher matcher = DomainMatcher.build(List.of(
                rule("*.b.com", "192.0.2.2"),
                rule("*.x.b.com", "192.0.2.3"),
                rule("www.x.b.com", "192.0.2.4")));
        assertEquals("192.0.2.4", matchedAddress(matcher, "www.x.b.com"), "精确 > 通配");
        assertEquals("192.0.2.3", matchedAddress(matcher, "a.x.b.com"), "最深通配优先");
        assertEquals("192.0.2.3", matchedAddress(matcher, "a.b.x.b.com"));
        assertEquals("192.0.2.2", matchedAddress(matcher, "other.b.com"));
    }

    @Test
    void 非法域名规则构建失败() {
        assertThrows(IllegalArgumentException.class,
                () -> DomainMatcher.build(List.of(rule("*.b", "192.0.2.1"))));
        assertThrows(IllegalArgumentException.class,
                () -> DomainMatcher.build(List.of(rule("bad_.com", "192.0.2.1"))));
        assertThrows(IllegalArgumentException.class,
                () -> DomainMatcher.build(List.of(rule("-a.com", "192.0.2.1"))));
        assertThrows(IllegalArgumentException.class,
                () -> DomainMatcher.build(List.of(rule("", "192.0.2.1"))));
    }

    @Test
    void 多级路径与无尾点域名命中同一规则() {
        DomainMatcher matcher = DomainMatcher.build(List.of(
                rule("*.b.com", "192.0.2.2")));
        for (String qname : List.of("x.b.com", "x.y.b.com", "x.y.z.b.com", "x.y.z.w.b.com")) {
            assertEquals("192.0.2.2", matchedAddress(matcher, qname), qname);
        }
    }

    @Test
    void 高并发匹配结果一致且无锁替换不撕裂() throws Exception {
        DomainRoutingRule first = rule("*.routed.test", "192.0.2.10");
        DomainRoutingRule second = rule("*.routed.test", "192.0.2.11");
        AtomicReference<DomainMatcher> holder =
                new AtomicReference<>(DomainMatcher.build(List.of(first)));
        int threads = 8;
        int iterations = 5_000;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Throwable> errors = java.util.Collections.synchronizedList(new ArrayList<>());
        for (int t = 0; t < threads; t++) {
            pool.execute(() -> {
                try {
                    start.await();
                    for (int i = 0; i < iterations; i++) {
                        DomainRoutingRule hit = holder.get().match("a.routed.test");
                        if (hit != null) {
                            String address = hit.endpoint().address();
                            if (!"192.0.2.10".equals(address) && !"192.0.2.11".equals(address)) {
                                errors.add(new IllegalStateException("撕裂引用: " + address));
                            }
                        }
                    }
                } catch (Throwable e) {
                    errors.add(e);
                }
            });
        }
        start.countDown();
        // 主线程并发原子替换：查询线程要么看到旧树要么看到新树，绝无中间态
        for (int i = 0; i < 200; i++) {
            holder.set(DomainMatcher.build(List.of(i % 2 == 0 ? second : first)));
        }
        pool.shutdown();
        assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS));
        assertEquals(List.of(), errors, "并发匹配不得出现异常或撕裂");
        assertEquals("192.0.2.10", matchedAddress(holder.get(), "a.routed.test"));
    }

    @Test
    void 规则计数与空树语义() {
        assertEquals(0, DomainMatcher.empty().ruleCount());
        assertEquals(2, DomainMatcher.build(List.of(
                rule("www.a.com", "192.0.2.1"),
                rule("*.b.com", "192.0.2.2"))).ruleCount());
    }
}