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

package com.example.dns.proxy;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.core.exchange.DnsExchange;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.filter.FilterAction;
import com.example.dns.filter.FilterDecision;
import com.example.dns.filter.FilterEngine;
import com.example.dns.filter.FilterResult;
import com.example.dns.filter.FilterStage;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 黑白名单阶段「命中即短路」顺序专项：用可观测的 {@link FilterEngine} 桩记录各段调用，
 * 断言一旦某层命中，其后的层（以及上游回源）都不得再被调用。
 */
class DnsHandlerPipelineOrderTest {

    /** 记录每段调用并返回预设结果；未预设段返回 allowed()（未命中）。 */
    private static final class StageStub implements FilterEngine {
        final List<FilterStage> calls = new ArrayList<>();
        final Map<FilterStage, FilterResult> results = new EnumMap<>(FilterStage.class);

        @Override
        public FilterDecision evaluate(String normalizedQname) {
            return FilterDecision.DEFAULT;
        }

        @Override
        public FilterResult evaluateStage(DnsRequest request, FilterStage stage) {
            calls.add(stage);
            return results.getOrDefault(stage, FilterResult.allowed());
        }

        @Override
        public void reload() {
        }
    }

    private static DnsRequest request() {
        return new DnsRequest("9", "192.168.1.5", "www.example.com.",
                RecordType.A, true, System.currentTimeMillis(), new byte[0]);
    }

    private static DnsExchange exchange() {
        return new DnsExchange(request(), new InetSocketAddress("192.168.1.5", 5353));
    }

    private static DnsHandlerPipeline pipeline(FilterEngine engine, AtomicInteger upstreamCalls) {
        return new DnsHandlerPipeline(engine, null,
                req -> {
                    upstreamCalls.incrementAndGet();
                    return CompletableFuture.completedFuture(
                            ResponseFactory.noerror(req.id(),
                                    ResponseFactory.a(req.normalizedQname(), 60, "8.8.8.8")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
    }

    private static FilterResult allowHit() {
        return FilterResult.allowedBy("safe.example.com", "local-allow");
    }

    private static FilterResult blockHit() {
        return FilterResult.blockedBy(FilterAction.nxdomain(), "ads.example.com",
                "local-block", "||ads.example.com^");
    }

    @Test
    void 本地白名单命中即放行_后续三层与上游检测全部跳过但仍回源() {
        StageStub stub = new StageStub();
        stub.results.put(FilterStage.LOCAL_ALLOWLIST, allowHit());
        AtomicInteger upstream = new AtomicInteger();
        DnsResponse resp = pipeline(stub, upstream).handle(exchange()).toCompletableFuture().join();

        assertEquals(List.of(FilterStage.LOCAL_ALLOWLIST), stub.calls,
                "白名单命中后不得再评估任何黑名单/云端段");
        assertEquals(1, upstream.get(), "白名单是放行，必须正常回源");
        assertEquals(DnsErrorCode.NOERROR, resp.rcode());
    }

    @Test
    void 本地黑名单命中即拦截_云端段与上游全部跳过() {
        StageStub stub = new StageStub();
        stub.results.put(FilterStage.LOCAL_RULES, blockHit());
        AtomicInteger upstream = new AtomicInteger();
        DnsResponse resp = pipeline(stub, upstream).handle(exchange()).toCompletableFuture().join();

        assertEquals(List.of(FilterStage.LOCAL_ALLOWLIST, FilterStage.LOCAL_RULES), stub.calls,
                "本地白名单未命中→本地黑名单命中后必须终止，不得进入云端/AI");
        assertEquals(0, upstream.get(), "拦截不得回源");
        assertEquals(DnsErrorCode.NXDOMAIN, resp.rcode());
    }

    @Test
    void 云端白名单命中即放行_云端黑名单跳过但仍回源() {
        StageStub stub = new StageStub();
        stub.results.put(FilterStage.CLOUD_ALLOWLIST, FilterResult.allowedBy("x", "cloud-allow"));
        AtomicInteger upstream = new AtomicInteger();
        DnsResponse resp = pipeline(stub, upstream).handle(exchange()).toCompletableFuture().join();

        assertEquals(List.of(FilterStage.LOCAL_ALLOWLIST, FilterStage.LOCAL_RULES,
                        FilterStage.CLOUD_ALLOWLIST), stub.calls,
                "云端白名单命中后不得再评估云端黑名单");
        assertEquals(1, upstream.get(), "云端白名单放行必须回源");
        assertEquals(DnsErrorCode.NOERROR, resp.rcode());
    }

    @Test
    void 云端黑名单命中即拦截_上游跳过() {
        StageStub stub = new StageStub();
        stub.results.put(FilterStage.CLOUD_RULES, blockHit());
        AtomicInteger upstream = new AtomicInteger();
        DnsResponse resp = pipeline(stub, upstream).handle(exchange()).toCompletableFuture().join();

        assertEquals(List.of(FilterStage.LOCAL_ALLOWLIST, FilterStage.LOCAL_RULES,
                FilterStage.CLOUD_ALLOWLIST, FilterStage.CLOUD_RULES), stub.calls,
                "四层严格按序评估，云端黑名单命中即终止");
        assertEquals(0, upstream.get(), "拦截不得回源");
        assertEquals(DnsErrorCode.NXDOMAIN, resp.rcode());
    }

    @Test
    void 四层全未命中_正常回源() {
        StageStub stub = new StageStub();
        AtomicInteger upstream = new AtomicInteger();
        DnsResponse resp = pipeline(stub, upstream).handle(exchange()).toCompletableFuture().join();

        assertEquals(List.of(FilterStage.LOCAL_ALLOWLIST, FilterStage.LOCAL_RULES,
                FilterStage.CLOUD_ALLOWLIST, FilterStage.CLOUD_RULES), stub.calls);
        assertEquals(1, upstream.get());
        assertEquals(DnsErrorCode.NOERROR, resp.rcode());
        assertFalse(resp.authoritative());
    }
}