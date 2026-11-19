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
import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.filter.FilterAction;
import com.example.dns.filter.FilterDecision;
import com.example.dns.filter.FilterEngine;
import com.example.dns.filter.FilterResult;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.HomeHistorySnapshot;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.metrics.performance.PerformanceSnapshot;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 消息处理器埋点：一次查询必须同时进入 QPS 窗口、延迟直方图与失败分类，
 * 且被过滤拦截的应答不得计入解析失败。
 */
class DnsServerHandlerPerformanceTest {

    private static final InetSocketAddress CLIENT = new InetSocketAddress("127.0.0.1", 5353);

    @Test
    void 完整链路埋点覆盖成功失败与上游维度() {
        PerformanceMetrics performance = new PerformanceMetrics();
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                null, null,
                DnsServerHandlerPerformanceTest::resolve,
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        DnsServerHandler handler = new DnsServerHandler(new DnsjavaCodec(), pipeline, performance);

        handler.process(query("ok.example."), CLIENT, "UDP");
        handler.process(query("servfail.example."), CLIENT, "UDP");
        handler.process(query("nx.example."), CLIENT, "UDP");

        PerformanceSnapshot snapshot = performance.snapshot();

        assertEquals(3, snapshot.totalQueriesInWindow(), "三次查询都进入 QPS 窗口");
        assertEquals(3, snapshot.latency().overall().samples(), "三次响应都记录整体耗时");
        assertEquals(3, snapshot.latency().cacheMiss().samples());
        assertEquals(2, snapshot.latency().upstreams().get("1.1.1.1:53").samples(),
                "成功应答与 NXDOMAIN 应答都归因到实际上游节点");
        assertEquals(1, snapshot.latency().upstreams().get("9.9.9.9:53").samples());
        assertEquals(1, snapshot.failures().total(),
                "只有 SERVFAIL 计入失败，NXDOMAIN 不计入");
        assertEquals(1, snapshot.lifetimeFailures(),
                "SERVFAIL 计入启动至今累计（卡片主值），NXDOMAIN 不计");
        assertEquals(1, snapshot.failures().upstreamTimeoutOrServfail());
        assertEquals(1, snapshot.failures().nxdomain());
        assertEquals(0, snapshot.failures().refused());
        assertEquals(1.0 / 3.0, snapshot.failures().rate(), 0.000001,
                "NXDOMAIN 是正常业务响应，不得抬高失败率");

        HomeHistorySnapshot history = performance.snapshotHistory();
        assertEquals(3, history.queries().get(11).count());
        assertEquals(0, history.blocked().get(11).count());
        assertEquals(3, history.cacheHitRate().points().get(11).misses(),
                "三次响应均访问上游，应计入三次缓存未命中");
        assertEquals(0, history.cacheHitRate().points().get(11).hits());
        assertEquals(1, history.failures().get(11).count(),
                "SERVFAIL 计入小时级失败折线，与 60 秒窗口双写");
    }

    @Test
    void 主动拦截的NXDOMAIN不计入解析失败() {
        PerformanceMetrics performance = new PerformanceMetrics();
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        FilterEngine blockAll = new FilterEngine() {
            @Override
            public FilterDecision evaluate(String normalizedQname) {
                return FilterDecision.BLOCK;
            }

            @Override
            public void reload() {
            }
        };
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                blockAll, null,
                request -> CompletableFuture.completedFuture(
                        new DnsResponse(request.id(), DnsErrorCode.NOERROR, List.of(), false, null, 0)),
                List.of(), List.of(), null, metrics);
        DnsServerHandler handler = new DnsServerHandler(new DnsjavaCodec(), pipeline, performance);

        handler.process(query("blocked.example."), CLIENT, "UDP");

        PerformanceSnapshot snapshot = performance.snapshot();

        assertEquals(1, snapshot.totalQueriesInWindow());
        assertEquals(0, snapshot.failures().total(), "主动拦截必须与解析失败分开统计");
        assertEquals(0, snapshot.lifetimeFailures(), "主动拦截不得计入启动至今累计");
        assertEquals(1, snapshot.latency().overall().samples(),
                "拦截应答仍然是完整响应，应记录总耗时");
        assertEquals(1, metrics.getCounterValue("dns.query.blocked"),
                "黑名单拦截（BLOCK_NXDOMAIN）计入 dns.query.blocked");
        assertEquals(0, metrics.getCounterValue("dns.query.rewritten"),
                "拦截不是重写，不得计入 dns.query.rewritten");

        HomeHistorySnapshot history = performance.snapshotHistory();
        assertEquals(1, history.blocked().get(11).count(),
                "BLOCK_NXDOMAIN 应计入小时级拦截量");
        assertEquals(0, history.cacheHitRate().points().get(11).hits(),
                "被拦截查询不得参与缓存命中率");
        assertEquals(0, history.cacheHitRate().points().get(11).misses(),
                "被拦截查询不得参与缓存命中率");
        assertEquals(0, history.failures().get(11).count(),
                "主动拦截不得计入解析失败折线");
    }

    @Test
    void 重写规则不计入拦截次数() {
        PerformanceMetrics performance = new PerformanceMetrics();
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        FilterEngine rewriteAll = new FilterEngine() {
            @Override
            public FilterDecision evaluate(String normalizedQname) {
                return FilterDecision.ALLOW;
            }

            @Override
            public FilterResult evaluate(DnsRequest request) {
                // REWRITE_A 属改写动作，不是拦截
                return FilterResult.blockedBy(FilterAction.rewriteA("192.0.2.1", 60),
                        "rewrite.example", "rewrite", "rewrite.example 192.0.2.1");
            }

            @Override
            public void reload() {
            }
        };
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                rewriteAll, null,
                request -> CompletableFuture.completedFuture(
                        new DnsResponse(request.id(), DnsErrorCode.NOERROR, List.of(), false, null, 0)),
                List.of(), List.of(), null, metrics);
        DnsServerHandler handler = new DnsServerHandler(new DnsjavaCodec(), pipeline, performance);

        handler.process(query("rewrite.example."), CLIENT, "UDP");

        PerformanceSnapshot snapshot = performance.snapshot();
        HomeHistorySnapshot history = performance.snapshotHistory();

        assertEquals(0, history.blocked().get(11).count(),
                "重写属改写，不得计入小时级拦截量");
        assertEquals(0, metrics.getCounterValue("dns.query.blocked"),
                "dns.query.blocked 只统计黑名单与自定义拦截");
        assertEquals(1, metrics.getCounterValue("dns.query.rewritten"),
                "重写命中应单独计入 dns.query.rewritten");
        assertEquals(0, history.cacheHitRate().points().get(11).hits(),
                "重写查询不回源，不得参与缓存命中率");
        assertEquals(0, history.cacheHitRate().points().get(11).misses(),
                "重写查询不回源，不得参与缓存命中率");
        assertEquals(0, snapshot.failures().total(),
                "重写应答不得计入解析失败");
    }

    private static CompletableFuture<DnsResponse> resolve(DnsRequest request) {
        return switch (request.normalizedQname()) {
            case "ok.example" -> CompletableFuture.completedFuture(new DnsResponse(
                    request.id(), DnsErrorCode.NOERROR, List.of(), false, "1.1.1.1:53", 0));
            case "servfail.example" -> CompletableFuture.completedFuture(new DnsResponse(
                    request.id(), DnsErrorCode.SERVFAIL, List.of(), false, "9.9.9.9:53", 0));
            default -> CompletableFuture.completedFuture(new DnsResponse(
                    request.id(), DnsErrorCode.NXDOMAIN, List.of(), false, "1.1.1.1:53", 0));
        };
    }

    private static byte[] query(String qname) {
        Record question = Record.newRecord(Name.fromConstantString(qname), Type.A, DClass.IN);
        return Message.newQuery(question).toWire();
    }
}