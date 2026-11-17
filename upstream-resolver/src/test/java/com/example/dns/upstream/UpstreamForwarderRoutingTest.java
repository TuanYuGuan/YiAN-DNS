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

package com.example.dns.upstream;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsResponse;
import com.example.dns.upstream.routing.DomainRoutingRule;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * UpstreamForwarder 域名分流行为：命中直连专属上游、独立超时返回 SERVFAIL 族、
 * 专属上游熔断后自动降级默认调度引擎、规则热替换。
 */
class UpstreamForwarderRoutingTest {

    private static UpstreamForwarder forwarderWithDefault(MockDnsUpstream defaultUpstream)
            throws Exception {
        UpstreamConfig config = UpstreamConfig.builder()
                .endpoint(UpstreamEndpoint.udp("127.0.0.1", defaultUpstream.port()))
                .totalTimeout(8_000)
                .build();
        return new UpstreamForwarder(config);
    }

    private static DnsResponse await(CompletionStage<DnsResponse> stage) throws Exception {
        return stage.toCompletableFuture().get(15, TimeUnit.SECONDS);
    }

    private static void awaitRules(UpstreamForwarder forwarder, int count)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + 5_000;
        while (System.currentTimeMillis() < deadline) {
            if (forwarder.domainMatcher().ruleCount() == count) {
                return;
            }
            Thread.sleep(20);
        }
        assertEquals(count, forwarder.domainMatcher().ruleCount(), "分流规则后台构建超时");
    }

    @Test
    void 命中分流绕过默认调度直连专属上游() throws Exception {
        try (MockDnsUpstream designated = MockDnsUpstream.udp(0, "9.9.9.9");
             MockDnsUpstream fallback = MockDnsUpstream.udp(0, "8.8.8.8");
             UpstreamForwarder forwarder = forwarderWithDefault(fallback)) {
            forwarder.setDomainRouting(List.of(DomainRoutingRule.of(
                    "*.routed.test", "127.0.0.1:" + designated.port(), 2_000)));
            awaitRules(forwarder, 1);

            DnsResponse routed = await(forwarder.resolve(
                    MockDnsUpstream.dnsRequest("a.routed.test", MockDnsUpstream.buildQuery("a.routed.test"))));
            assertEquals(DnsErrorCode.NOERROR, routed.rcode());
            assertEquals("9.9.9.9", routed.answers().getFirst().value(), "命中分流必须走专属上游");
            assertEquals(1, designated.udpCount());
            assertEquals(0, fallback.udpCount(), "命中分流的查询不得进入默认调度池");
            assertEquals(1, forwarder.stats().routedHits());

            DnsResponse fallbackAnswer = await(forwarder.resolve(
                    MockDnsUpstream.dnsRequest("other.test", MockDnsUpstream.buildQuery("other.test"))));
            assertEquals(DnsErrorCode.NOERROR, fallbackAnswer.rcode());
            assertEquals("8.8.8.8", fallbackAnswer.answers().getFirst().value(), "未命中继续走默认调度");
            assertEquals(1, forwarder.stats().routedHits(), "未命中不得计入分流命中");
        }
    }

    @Test
    void 专属上游宕机按独立超时返回不降级默认池() throws Exception {
        try (MockDnsUpstream silent = MockDnsUpstream.udp(0, "9.9.9.9", 0, true);
             MockDnsUpstream fallback = MockDnsUpstream.udp(0, "8.8.8.8");
             UpstreamForwarder forwarder = forwarderWithDefault(fallback)) {
            forwarder.setDomainRouting(List.of(DomainRoutingRule.of(
                    "*.routed.test", "127.0.0.1:" + silent.port(), 300)));
            awaitRules(forwarder, 1);

            DnsResponse response = await(forwarder.resolve(
                    MockDnsUpstream.dnsRequest("a.routed.test", MockDnsUpstream.buildQuery("a.routed.test"))));
            assertEquals(DnsErrorCode.UPSTREAM_TIMEOUT, response.rcode(),
                    "专属上游静默必须在独立超时内返回 UPSTREAM_TIMEOUT（管线映射 SERVFAIL）");
            assertTrue(response.answers().isEmpty());
            assertEquals(0, fallback.udpCount(), "超时直接返回 SERVFAIL 族，不得死等也不得降级默认池");
        }
    }

    @Test
    void 专属上游熔断后自动降级默认调度引擎() throws Exception {
        int deadPort = MockDnsUpstream.deadPort();
        try (MockDnsUpstream fallback = MockDnsUpstream.udp(0, "8.8.8.8");
             UpstreamForwarder forwarder = forwarderWithDefault(fallback)) {
            forwarder.setDomainRouting(List.of(DomainRoutingRule.of(
                    "*.routed.test", "127.0.0.1:" + deadPort, 200)));
            awaitRules(forwarder, 1);

            for (int i = 0; i < DomainRoutingRule.FAILURE_THRESHOLD; i++) {
                DnsResponse failed = await(forwarder.resolve(
                        MockDnsUpstream.dnsRequest("a.routed.test",
                                MockDnsUpstream.buildQuery("a.routed.test"))));
                assertTrue(failed.rcode() == DnsErrorCode.UPSTREAM_TIMEOUT
                                || failed.rcode() == DnsErrorCode.UPSTREAM_FAILURE,
                        "熔断前失败照实返回: " + failed.rcode());
            }
            // 连续失败达到阈值 → 专属熔断 open → 第 4 次自动降级默认调度
            DnsResponse degraded = await(forwarder.resolve(
                    MockDnsUpstream.dnsRequest("a.routed.test", MockDnsUpstream.buildQuery("a.routed.test"))));
            assertEquals(DnsErrorCode.NOERROR, degraded.rcode());
            assertEquals("8.8.8.8", degraded.answers().getFirst().value(), "熔断后必须降级到默认池");
            assertEquals(1, forwarder.stats().routedDegraded());
            assertTrue(fallback.udpCount() >= 1, "降级查询应到达默认上游");
        }
    }

    @Test
    void 规则热替换立即生效并关闭旧通道() throws Exception {
        try (MockDnsUpstream designated = MockDnsUpstream.udp(0, "9.9.9.9");
             MockDnsUpstream fallback = MockDnsUpstream.udp(0, "8.8.8.8");
             UpstreamForwarder forwarder = forwarderWithDefault(fallback)) {
            forwarder.setDomainRouting(List.of(DomainRoutingRule.of(
                    "*.routed.test", "127.0.0.1:" + designated.port(), 2_000)));
            awaitRules(forwarder, 1);
            assertEquals(DnsErrorCode.NOERROR, await(forwarder.resolve(
                    MockDnsUpstream.dnsRequest("a.routed.test",
                            MockDnsUpstream.buildQuery("a.routed.test")))).rcode());

            forwarder.setDomainRouting(List.of());
            awaitRules(forwarder, 0);
            DnsResponse response = await(forwarder.resolve(
                    MockDnsUpstream.dnsRequest("a.routed.test", MockDnsUpstream.buildQuery("a.routed.test"))));
            assertEquals("8.8.8.8", response.answers().getFirst().value(),
                    "规则清空后同域名必须回到默认调度");
        }
    }

    @Test
    void 并发查询与规则替换互不撕裂() throws Exception {
        try (MockDnsUpstream fallback = MockDnsUpstream.udp(0, "8.8.8.8");
             UpstreamForwarder forwarder = forwarderWithDefault(fallback)) {
            forwarder.setDomainRouting(List.of(DomainRoutingRule.of(
                    "*.routed.test", "192.0.2.10", 2_000)));
            awaitRules(forwarder, 1);

            int threads = 8;
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            CountDownLatch start = new CountDownLatch(1);
            List<Throwable> errors = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
            for (int t = 0; t < threads; t++) {
                pool.execute(() -> {
                    try {
                        start.await();
                        for (int i = 0; i < 3_000; i++) {
                            DomainRoutingRule hit =
                                    forwarder.domainMatcher().match("a.routed.test");
                            if (hit != null && !"192.0.2.10".equals(hit.endpoint().address())
                                    && !"192.0.2.11".equals(hit.endpoint().address())) {
                                errors.add(new IllegalStateException("撕裂引用: "
                                        + hit.endpoint().address()));
                            }
                        }
                    } catch (Throwable e) {
                        errors.add(e);
                    }
                });
            }
            start.countDown();
            for (int i = 0; i < 100; i++) {
                forwarder.setDomainRouting(List.of(DomainRoutingRule.of(
                        "*.routed.test", i % 2 == 0 ? "192.0.2.10" : "192.0.2.11", 2_000)));
            }
            pool.shutdown();
            assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS));
            assertEquals(List.of(), errors, "并发查询/替换不得出现异常或撕裂");
        }
    }

    @Test
    void 并发真实查询全部正常返回() throws Exception {
        try (MockDnsUpstream designated = MockDnsUpstream.udp(0, "9.9.9.9");
             MockDnsUpstream fallback = MockDnsUpstream.udp(0, "8.8.8.8");
             UpstreamForwarder forwarder = forwarderWithDefault(fallback)) {
            forwarder.setDomainRouting(List.of(DomainRoutingRule.of(
                    "*.routed.test", "127.0.0.1:" + designated.port(), 2_000)));
            awaitRules(forwarder, 1);

            List<CompletableFuture<DnsResponse>> futures = new java.util.ArrayList<>();
            for (int i = 0; i < 64; i++) {
                String qname = (i % 2 == 0) ? "a.routed.test" : "other.test";
                futures.add(forwarder.resolve(
                        MockDnsUpstream.dnsRequest(qname, MockDnsUpstream.buildQuery(qname))
                                ).toCompletableFuture());
            }
            CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new)).get(15, TimeUnit.SECONDS);
            for (CompletableFuture<DnsResponse> future : futures) {
                assertEquals(DnsErrorCode.NOERROR, future.get().rcode());
            }
            assertTrue(forwarder.stats().routedHits() >= 32, "分流命中统计正确累计");
        }
    }
}