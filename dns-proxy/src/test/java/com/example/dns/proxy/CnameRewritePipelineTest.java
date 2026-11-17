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
import com.example.dns.api.ResolvedRecord;
import com.example.dns.core.codec.DnsQueryBuilder;
import com.example.dns.core.exchange.DnsExchange;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.filter.UserAwareFilterEngine;
import com.example.dns.filter.rule.FilterRuleGroup;
import com.example.dns.filter.rule.RuleGroupType;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.Message;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CNAME 重写补全：命中 CNAME 重写后必须把目标域名的地址一并带回，
 * 否则客户端（Windows nslookup / 系统解析器）只拿到 CNAME 而显示无地址。
 */
class CnameRewritePipelineTest {

    private static final String REWRITE_RULE = "www.hao123.com www.baidu.com";

    @Test
    void a查询返回CNAME并补全目标A记录() {
        List<DnsRequest> followed = new ArrayList<>();
        DnsHandlerPipeline pipeline = pipeline((request) -> {
            followed.add(request);
            return CompletableFuture.completedFuture(ResponseFactory.noerror(request.id(),
                    new ResolvedRecord("www.baidu.com.", RecordType.CNAME, 771, "www.a.shifen.com."),
                    ResponseFactory.a("www.a.shifen.com.", 85, "39.156.70.239"),
                    ResponseFactory.aaaa("www.a.shifen.com.", 85, "2001:db8::1")));
        });

        DnsResponse response = answer(pipeline, RecordType.A);

        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertEquals(3, response.answers().size(), "CNAME 链 + 目标 A，丢弃无关类型");
        assertEquals(RecordType.CNAME, response.answers().get(0).type());
        assertEquals("www.baidu.com", response.answers().get(0).value());
        assertEquals(RecordType.CNAME, response.answers().get(1).type());
        assertEquals(RecordType.A, response.answers().get(2).type());
        assertEquals("39.156.70.239", response.answers().get(2).value());

        assertEquals(1, followed.size(), "只发起一次跟随查询");
        DnsRequest follow = followed.get(0);
        assertEquals("www.baidu.com.", follow.qname());
        assertEquals(RecordType.A, follow.qtype());
        assertQueryWire(follow.rawQuery(), "www.baidu.com.", Type.A);
    }

    @Test
    void aaaa查询补全目标Ipv6记录() {
        List<DnsRequest> followed = new ArrayList<>();
        DnsHandlerPipeline pipeline = pipeline((request) -> {
            followed.add(request);
            return CompletableFuture.completedFuture(ResponseFactory.noerror(request.id(),
                    ResponseFactory.aaaa("www.baidu.com.", 120, "2001:db8::2")));
        });

        DnsResponse response = answer(pipeline, RecordType.AAAA);

        assertEquals(2, response.answers().size());
        assertEquals(RecordType.CNAME, response.answers().get(0).type());
        assertEquals(RecordType.AAAA, response.answers().get(1).type());
        assertEquals("2001:db8::2", response.answers().get(1).value());
        assertEquals(RecordType.AAAA, followed.get(0).qtype());
        assertQueryWire(followed.get(0).rawQuery(), "www.baidu.com.", Type.AAAA);
    }

    @Test
    void 非地址查询只回CNAME且不访问上游() {
        AtomicInteger calls = new AtomicInteger();
        DnsHandlerPipeline pipeline = pipeline((request) -> {
            calls.incrementAndGet();
            return CompletableFuture.completedFuture(ResponseFactory.noerror(request.id()));
        });

        DnsResponse response = answer(pipeline, RecordType.TXT);

        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertEquals(1, response.answers().size());
        assertEquals(RecordType.CNAME, response.answers().get(0).type());
        assertEquals(0, calls.get(), "TXT 查询不应触发跟随解析");
    }

    @Test
    void 目标解析失败时仍回CNAME且不影响rcode() {
        DnsHandlerPipeline pipeline = pipeline((request) -> CompletableFuture.completedFuture(
                ResponseFactory.refused(request.id())));

        DnsResponse response = answer(pipeline, RecordType.A);

        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertEquals(1, response.answers().size());
        assertEquals(RecordType.CNAME, response.answers().get(0).type());
    }

    @Test
    void 已跟随标记存在时不再递归查询上游() {
        AtomicInteger calls = new AtomicInteger();
        DnsHandlerPipeline pipeline = pipeline((request) -> {
            calls.incrementAndGet();
            return CompletableFuture.completedFuture(ResponseFactory.noerror(request.id()));
        });

        DnsRequest request = request(RecordType.A);
        DnsExchange exchange = new DnsExchange(request,
                new InetSocketAddress("127.0.0.1", 5353));
        exchange.attribute(DnsHandlerPipeline.ATTR_CNAME_FOLLOWED, Boolean.TRUE);

        pipeline.handle(exchange).toCompletableFuture().join();

        assertEquals(1, exchange.response().answers().size());
        assertEquals(RecordType.CNAME, exchange.response().answers().get(0).type());
        assertEquals(0, calls.get(), "防递归标记命中后不得再查上游");
    }

    private static DnsHandlerPipeline pipeline(
            java.util.function.Function<DnsRequest, CompletionStage<DnsResponse>> resolver) {
        FilterRuleGroup rewrites = FilterRuleGroup.builder("test-rewrite")
                .type(RuleGroupType.REWRITE)
                .addRules(com.example.dns.filter.parse.RuleParser.parseList(
                        REWRITE_RULE, "test"))
                .build();
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(rewrites)
                .build();
        return new DnsHandlerPipeline(engine, null, resolver, List.of(), List.of(), null,
                new InMemoryMetricsRegistry());
    }

    private static DnsRequest request(RecordType qtype) {
        return new DnsRequest("req-1", "127.0.0.1", "www.hao123.com.", qtype, true,
                System.currentTimeMillis(), DnsQueryBuilder.build("www.hao123.com", qtype));
    }

    private static DnsResponse answer(DnsHandlerPipeline pipeline, RecordType qtype) {
        DnsExchange exchange = new DnsExchange(request(qtype),
                new InetSocketAddress("127.0.0.1", 5353));
        pipeline.handle(exchange).toCompletableFuture().join();
        return exchange.response();
    }

    private static void assertQueryWire(byte[] wire, String qname, int qtype) {
        try {
            Message message = new Message(wire);
            assertTrue(message.getHeader().getFlag(org.xbill.DNS.Flags.RD), "跟随查询需带 RD");
            assertEquals(1, message.getHeader().getCount(0));
            assertEquals(qname, message.getQuestion().getName().toString());
            assertEquals(qtype, message.getQuestion().getType());
        } catch (IOException e) {
            throw new AssertionError("跟随查询报文不可解析", e);
        }
    }
}