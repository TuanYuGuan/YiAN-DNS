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
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import org.xbill.DNS.Rcode;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 上游转发端到端测试：真实回环 UDP/TCP mock 上游，
 * 覆盖单上游成功、TCP 透传、轮询分流、故障切换、超时降级、并发拒绝、熔断跳过。
 */
class UpstreamForwarderTest {

    @Test
    void udpForwardSuccess() throws Exception {
        try (MockDnsUpstream mock = MockDnsUpstream.udp(Rcode.NOERROR, "9.9.9.9")) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", mock.port()).withTimeout(500))
                    .endpointTimeout(500)
                    .totalTimeout(2_000)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                DnsResponse response = forwarder
                        .resolve(MockDnsUpstream.dnsRequest("example.com",
                                MockDnsUpstream.buildQuery("example.com")))
                        .toCompletableFuture().get(3, TimeUnit.SECONDS);

                assertEquals(DnsErrorCode.NOERROR, response.rcode());
                assertEquals(1, response.answers().size());
                assertEquals("9.9.9.9", response.answers().getFirst().value());
                assertEquals("A", response.answers().getFirst().type().name());
                assertEquals(1, mock.udpCount());
                assertEquals(1, forwarder.stats().success());
            }
        }
    }

    @Test
    void tcpForwardSuccess() throws Exception {
        try (MockDnsUpstream mock = MockDnsUpstream.tcp(Rcode.NOERROR, "5.6.7.8")) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.tcp("127.0.0.1", mock.port()))
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                DnsResponse response = forwarder
                        .resolve(MockDnsUpstream.dnsRequest("tcp.test",
                                MockDnsUpstream.buildQuery("tcp.test")))
                        .toCompletableFuture().get(3, TimeUnit.SECONDS);

                assertEquals(DnsErrorCode.NOERROR, response.rcode());
                assertEquals("5.6.7.8", response.answers().getFirst().value());
                assertEquals(1, mock.tcpCount());
            }
        }
    }

    @Test
    void roundRobinSplitsBetweenHealthyUpstreams() throws Exception {
        try (MockDnsUpstream first = MockDnsUpstream.udp(Rcode.NOERROR, "1.1.1.1");
             MockDnsUpstream second = MockDnsUpstream.udp(Rcode.NOERROR, "2.2.2.2")) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", first.port()))
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", second.port()))
                    .strategy(LoadBalanceStrategy.ROUND_ROBIN)
                    .endpointTimeout(500)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                for (int i = 0; i < 4; i++) {
                    DnsResponse response = forwarder
                            .resolve(MockDnsUpstream.dnsRequest("rr-" + i,
                                    MockDnsUpstream.buildQuery("rr-" + i)))
                            .toCompletableFuture().get(3, TimeUnit.SECONDS);
                    assertEquals(DnsErrorCode.NOERROR, response.rcode());
                }
                assertEquals(2, first.udpCount());
                assertEquals(2, second.udpCount());
            }
        }
    }

    @Test
    void failoverSwitchesToSecondUpstream() throws Exception {
        int dead = MockDnsUpstream.deadPort();
        try (MockDnsUpstream alive = MockDnsUpstream.udp(Rcode.NOERROR, "10.0.0.1")) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", dead).withTimeout(300))
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", alive.port()))
                    .strategy(LoadBalanceStrategy.FAILOVER)
                    .endpointTimeout(300)
                    .totalTimeout(3_000)
                    .maxUpstreamAttempts(2)
                    .failureThreshold(10)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                DnsResponse response = forwarder
                        .resolve(MockDnsUpstream.dnsRequest("failover.test",
                                MockDnsUpstream.buildQuery("failover.test")))
                        .toCompletableFuture().get(5, TimeUnit.SECONDS);

                assertEquals(DnsErrorCode.NOERROR, response.rcode());
                assertEquals("10.0.0.1", response.answers().getFirst().value());
                assertTrue(response.upstreamAddress().contains(String.valueOf(alive.port())));
                assertEquals(1, forwarder.stats().failover());
            }
        }
    }

    @Test
    void allUpstreamsDownDegradesToUpstreamFailure() throws Exception {
        int dead = MockDnsUpstream.deadPort();
        int dead2 = MockDnsUpstream.deadPort();
        UpstreamConfig config = UpstreamConfig.builder()
                .endpoint(UpstreamEndpoint.udp("127.0.0.1", dead).withTimeout(200))
                .endpoint(UpstreamEndpoint.udp("127.0.0.1", dead2).withTimeout(200))
                .strategy(LoadBalanceStrategy.FAILOVER)
                .endpointTimeout(200)
                .totalTimeout(2_000)
                .failureThreshold(10)
                .build();
        try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
            DnsResponse response = forwarder
                    .resolve(MockDnsUpstream.dnsRequest("down.test",
                            MockDnsUpstream.buildQuery("down.test")))
                    .toCompletableFuture().get(5, TimeUnit.SECONDS);

            assertTrue(response.rcode() == DnsErrorCode.UPSTREAM_FAILURE
                            || response.rcode() == DnsErrorCode.UPSTREAM_TIMEOUT,
                    "全上游失败应降级为 UPSTREAM_* ，实际: " + response.rcode());
            assertTrue(response.answers().isEmpty());
            assertEquals(1, forwarder.stats().failed());
        }
    }

    @Test
    void silentUpstreamDegradesToTimeout() throws Exception {
        try (MockDnsUpstream silent = MockDnsUpstream.udp(Rcode.NOERROR, null, 0, true)) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", silent.port()).withTimeout(200))
                    .endpointTimeout(200)
                    .totalTimeout(2_000)
                    .failureThreshold(10)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                DnsResponse response = forwarder
                        .resolve(MockDnsUpstream.dnsRequest("timeout.test",
                                MockDnsUpstream.buildQuery("timeout.test")))
                        .toCompletableFuture().get(5, TimeUnit.SECONDS);

                assertEquals(DnsErrorCode.UPSTREAM_TIMEOUT, response.rcode());
                assertEquals(1, forwarder.stats().timeouts());
            }
        }
    }

    @Test
    void nxdomainFromUpstreamIsFinal() throws Exception {
        try (MockDnsUpstream mock = MockDnsUpstream.udp(Rcode.NXDOMAIN, null)) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", mock.port()))
                    .endpointTimeout(500)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                DnsResponse response = forwarder
                        .resolve(MockDnsUpstream.dnsRequest("nx.test",
                                MockDnsUpstream.buildQuery("nx.test")))
                        .toCompletableFuture().get(3, TimeUnit.SECONDS);

                assertEquals(DnsErrorCode.NXDOMAIN, response.rcode());
                assertEquals(1, mock.udpCount());
                assertEquals(1, forwarder.stats().success());
            }
        }
    }

    @Test
    void overConcurrencyIsRejectedFast() throws Exception {
        try (MockDnsUpstream slow = MockDnsUpstream.udp(Rcode.NOERROR, "8.8.8.8", 400, false)) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", slow.port()).withTimeout(2_000))
                    .endpointTimeout(2_000)
                    .totalTimeout(5_000)
                    .maxConcurrent(1)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                CompletionStage<DnsResponse> first = forwarder
                        .resolve(MockDnsUpstream.dnsRequest("slow-1",
                                MockDnsUpstream.buildQuery("slow-1")));
                Thread.sleep(100);

                DnsResponse rejected = forwarder
                        .resolve(MockDnsUpstream.dnsRequest("slow-2",
                                MockDnsUpstream.buildQuery("slow-2")))
                        .toCompletableFuture().get(1, TimeUnit.SECONDS);

                assertEquals(DnsErrorCode.UPSTREAM_FAILURE, rejected.rcode());
                assertEquals(1, forwarder.stats().rejected());

                DnsResponse firstDone = first.toCompletableFuture().get(5, TimeUnit.SECONDS);
                assertEquals(DnsErrorCode.NOERROR, firstDone.rcode());
            }
        }
    }

    @Test
    void circuitBreakerSkipsOpenedUpstream() throws Exception {
        int dead = MockDnsUpstream.deadPort();
        try (MockDnsUpstream alive = MockDnsUpstream.udp(Rcode.NOERROR, "7.7.7.7")) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", dead).withTimeout(200))
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", alive.port()))
                    .strategy(LoadBalanceStrategy.FAILOVER)
                    .endpointTimeout(200)
                    .totalTimeout(2_000)
                    .maxUpstreamAttempts(2)
                    .failureThreshold(1)
                    .cooldown(60_000)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                DnsResponse firstAttempt = forwarder
                        .resolve(MockDnsUpstream.dnsRequest("cb-1",
                                MockDnsUpstream.buildQuery("cb-1")))
                        .toCompletableFuture().get(5, TimeUnit.SECONDS);
                assertEquals(DnsErrorCode.NOERROR, firstAttempt.rcode());
                assertEquals(1, forwarder.stats().failover());

                DnsResponse secondAttempt = forwarder
                        .resolve(MockDnsUpstream.dnsRequest("cb-2",
                                MockDnsUpstream.buildQuery("cb-2")))
                        .toCompletableFuture().get(5, TimeUnit.SECONDS);
                assertEquals(DnsErrorCode.NOERROR, secondAttempt.rcode());
                assertEquals(2, alive.udpCount());
                assertEquals(1, forwarder.stats().failover(),
                        "熔断打开后第二次查询不应再产生 failover");
                assertFalse(secondAttempt.answers().isEmpty());
            }
        }
    }

    @Test
    void priorityStrategyPrefersLowerPriorityValue() throws Exception {
        try (MockDnsUpstream primary = MockDnsUpstream.udp(Rcode.NOERROR, "10.1.1.1");
             MockDnsUpstream backup = MockDnsUpstream.udp(Rcode.NOERROR, "10.2.2.2")) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", backup.port()).withPriority(10))
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", primary.port()).withPriority(1))
                    .strategy(LoadBalanceStrategy.PRIORITY)
                    .endpointTimeout(500)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                List<String> upstreams = new ArrayList<>();
                for (int i = 0; i < 3; i++) {
                    DnsResponse response = forwarder
                            .resolve(MockDnsUpstream.dnsRequest("prio-" + i,
                                    MockDnsUpstream.buildQuery("prio-" + i)))
                            .toCompletableFuture().get(3, TimeUnit.SECONDS);
                    upstreams.add(response.upstreamAddress());
                }
                assertTrue(upstreams.stream().allMatch(u -> u.contains(String.valueOf(primary.port()))),
                        "优先级策略应始终首选 priority=1 的上游: " + upstreams);
                assertEquals(3, primary.udpCount());
                assertEquals(0, backup.udpCount());
            }
        }
    }

    @Test
    void sequentialStrategyUsesConfiguredOrder() throws Exception {
        try (MockDnsUpstream first = MockDnsUpstream.udp(Rcode.NOERROR, "1.0.0.1");
             MockDnsUpstream second = MockDnsUpstream.udp(Rcode.NOERROR, "2.0.0.2")) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", first.port()))
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", second.port()))
                    .strategy(LoadBalanceStrategy.SEQUENTIAL)
                    .endpointTimeout(500)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                for (int i = 0; i < 3; i++) {
                    DnsResponse response = forwarder
                            .resolve(MockDnsUpstream.dnsRequest("seq-" + i,
                                    MockDnsUpstream.buildQuery("seq-" + i)))
                            .toCompletableFuture().get(3, TimeUnit.SECONDS);
                    assertEquals("1.0.0.1", response.answers().getFirst().value());
                }
                assertEquals(3, first.udpCount());
                assertEquals(0, second.udpCount(), "顺序策略应始终先使用列表首个上游");
            }
        }
    }

    @Test
    void randomStrategySpreadsBetweenUpstreams() throws Exception {
        try (MockDnsUpstream first = MockDnsUpstream.udp(Rcode.NOERROR, "3.0.0.1");
             MockDnsUpstream second = MockDnsUpstream.udp(Rcode.NOERROR, "4.0.0.2")) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", first.port()))
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", second.port()))
                    .strategy(LoadBalanceStrategy.RANDOM)
                    .endpointTimeout(500)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                for (int i = 0; i < 20; i++) {
                    DnsResponse response = forwarder
                            .resolve(MockDnsUpstream.dnsRequest("rand-" + i,
                                    MockDnsUpstream.buildQuery("rand-" + i)))
                            .toCompletableFuture().get(3, TimeUnit.SECONDS);
                    assertEquals(DnsErrorCode.NOERROR, response.rcode());
                }
                assertTrue(first.udpCount() > 0 && second.udpCount() > 0,
                        "随机策略应在多个上游间分散查询");
                assertEquals(20, first.udpCount() + second.udpCount());
            }
        }
    }

    @Test
    void parallelStrategyQueriesAllUpstreamsAndUsesFastestResponse() throws Exception {
        try (MockDnsUpstream fast = MockDnsUpstream.udp(Rcode.NOERROR, "9.9.9.9", 0, false);
             MockDnsUpstream slow = MockDnsUpstream.udp(Rcode.NOERROR, "8.8.8.8", 300, false)) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", slow.port()))
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", fast.port()))
                    .strategy(LoadBalanceStrategy.PARALLEL)
                    .endpointTimeout(1_000)
                    .totalTimeout(2_000)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
                DnsResponse response = forwarder
                        .resolve(MockDnsUpstream.dnsRequest("parallel.test",
                                MockDnsUpstream.buildQuery("parallel.test")))
                        .toCompletableFuture().get(3, TimeUnit.SECONDS);
                assertEquals(DnsErrorCode.NOERROR, response.rcode());
                assertEquals("9.9.9.9", response.answers().getFirst().value(),
                        "同时查询应采用最先返回的成功应答");
                assertEquals(1, fast.udpCount());
                assertEquals(1, slow.udpCount(), "同时查询必须向所有上游各发一次");
            }
        }
    }

    @Test
    void configProviderExposesUpstreamServers() {
        UpstreamConfig config = UpstreamConfig.builder()
                .endpoint(UpstreamEndpoint.udp("8.8.8.8", 53))
                .endpoint(UpstreamEndpoint.dot("dns.google", 853, "dns.google"))
                .endpoint(UpstreamEndpoint.doh("dns.google", 443, "/dns-query"))
                .build();
        ConfigUpstreamProvider provider = new ConfigUpstreamProvider(config);

        assertEquals(3, provider.upstreams().size());
        assertEquals(com.example.dns.plugin.UpstreamProtocol.UDP, provider.upstreams().get(0).protocol());
        assertEquals(com.example.dns.plugin.UpstreamProtocol.DOT, provider.upstreams().get(1).protocol());
        assertEquals(com.example.dns.plugin.UpstreamProtocol.DOH, provider.upstreams().get(2).protocol());
        assertEquals("dns.google:853", provider.upstreams().get(1).authority());
    }

    @Test
    void malformedQueryIsRejectedWithoutNetwork() throws Exception {
        UpstreamConfig config = UpstreamConfig.builder()
                .endpoint(UpstreamEndpoint.udp("127.0.0.1", 53))
                .build();
        try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
            DnsRequest request = new DnsRequest("bad", "127.0.0.1", "bad", RecordType.A,
                    true, System.currentTimeMillis(), new byte[]{1, 2, 3});
            DnsResponse response = forwarder.resolve(request)
                    .toCompletableFuture().get(2, TimeUnit.SECONDS);
            assertEquals(DnsErrorCode.INTERNAL_ERROR, response.rcode());
        }
    }

    @Test
    void 趋势预测策略映射为独立查询方式() {
        assertEquals(LoadBalanceStrategy.TREND_PREDICTION,
                LoadBalanceStrategy.fromConfig("trend_prediction"));
        assertEquals(LoadBalanceStrategy.TREND_PREDICTION,
                LoadBalanceStrategy.fromConfig(" TREND_PREDICTION "));
        assertEquals(LoadBalanceStrategy.PARALLEL, LoadBalanceStrategy.fromConfig("parallel"));
        assertEquals(LoadBalanceStrategy.ROUND_ROBIN, LoadBalanceStrategy.fromConfig("something_else"));
    }

    /** 回归“有查询次数、无响应时间”：失败尝试必须有独立计数，且不得写入延迟样本。 */
    @Test
    void 失败尝试计入失败计数且不产生延迟样本() throws Exception {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        try (MockDnsUpstream silent = MockDnsUpstream.udp(Rcode.NOERROR, null, 0, true)) {
            UpstreamConfig config = UpstreamConfig.builder()
                    .endpoint(UpstreamEndpoint.udp("127.0.0.1", silent.port()).withTimeout(200))
                    .endpointTimeout(200)
                    .totalTimeout(2_000)
                    .failureThreshold(10)
                    .build();
            try (UpstreamForwarder forwarder = new UpstreamForwarder(config, metrics)) {
                DnsResponse response = forwarder.resolve(MockDnsUpstream.dnsRequest(
                                "fail-count.test", MockDnsUpstream.buildQuery("fail-count.test")))
                        .toCompletableFuture().get(5, TimeUnit.SECONDS);

                assertEquals(DnsErrorCode.UPSTREAM_TIMEOUT, response.rcode());
                String server = "127.0.0.1:" + silent.port();
                assertTrue(metrics.getCounterValue("dns.upstream.queries{" + server + "}") >= 1,
                        "每次尝试都应计入尝试次数");
                assertTrue(metrics.getCounterValue("dns.upstream.failures{" + server + "}") >= 1,
                        "超时尝试必须计入失败次数，否则面板只剩“有次数无延迟”");
                assertEquals(0L, metrics.latencySampleCount("dns.upstream.latency{" + server + "}"),
                        "失败尝试不得写入延迟样本");
                assertEquals(0.0,
                        metrics.averageLatency("dns.upstream.latency{" + server + "}"), 0.0001);
            }
        }
    }
}