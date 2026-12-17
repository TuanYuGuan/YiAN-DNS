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
import com.example.dns.cache.SimpleTtlCache;
import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.core.codec.DnsQueryBuilder;
import com.example.dns.core.exchange.DnsExchange;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.filter.FilterAction;
import com.example.dns.filter.FilterDecision;
import com.example.dns.filter.FilterEngine;
import com.example.dns.filter.FilterResult;
import com.example.dns.filter.FilterStage;
import com.example.dns.filter.client.ClientMatcher;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RA（Recursion Available，RFC 1034 §6.2 / RFC 1035 §4.1.1）标志位契约测试：
 * 严格区分「本地权威解析（Zone 命中）」与「外部解析（Zone 未命中）」。
 *
 * <p>断言分两层：{@link DnsResponse#recursionAvailable()} 校验流水线出口
 * （{@code finish}）的最后一道校准结果；再经 {@link DnsjavaCodec#encodeResponse}
 * 编码为 wire 报文后用 dnsjava 解析，验证 RA/AA 位真正落在 DNS 头上（且由
 * setFlag/unsetFlag 位运算产生，不破坏 QR/RD 等其他标志）。</p>
 */
class DnsHandlerPipelineRecursionTest {

    private static final String LOCAL_QNAME = "host.local.test";
    private static final String EXTERNAL_QNAME = "www.google.com";

    private static DnsRequest request(String qname) {
        return request(qname, "192.168.1.5");
    }

    private static DnsRequest request(String qname, String clientAddress) {
        byte[] query = DnsQueryBuilder.build(qname, RecordType.A);
        return new DnsRequest("7", clientAddress, qname + ".",
                RecordType.A, true, System.currentTimeMillis(), query);
    }

    private static DnsExchange exchange(DnsRequest request) {
        return new DnsExchange(request, new InetSocketAddress(request.clientAddress(), 5353));
    }

    private static DnsHandlerPipeline pipeline(DnsResponse upstreamResponse,
                                               AtomicInteger upstreamCalls) {
        return new DnsHandlerPipeline(null, null,
                request -> {
                    upstreamCalls.incrementAndGet();
                    return CompletableFuture.completedFuture(upstreamResponse);
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
    }

    /** 本地 Zone 权威应答（AA=1 的权威数据，含 CNAME 跨界的部分权威同口径）。 */
    private static Optional<DnsResponse> zoneHit(DnsRequest request) {
        return Optional.of(new DnsResponse(
                request.id(), DnsErrorCode.NOERROR,
                List.of(ResponseFactory.a(request.normalizedQname(), 60, "192.0.2.10")),
                false, null, 0, true));
    }

    /** wire 级断言：按 DnsjavaCodec 编码后解析 DNS 头标志位。 */
    private static Message encode(DnsResponse response, DnsRequest request) throws IOException {
        byte[] wire = new DnsjavaCodec().encodeResponse(response, request.rawQuery());
        return new Message(wire);
    }

    // 测试场景：构造本地 Zone 记录（host.local.test），开启递归——权威应答必须 AA=1 且 RA 强制 0
    @Test
    void zoneHitForcesAaOneAndRaZeroEvenWhenRecursionEnabled() throws IOException {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = pipeline(
                ResponseFactory.noerror("7", ResponseFactory.a(LOCAL_QNAME, 60, "8.8.8.8")),
                upstreamCalls);
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(this::zoneHitTarget);

        DnsResponse response = pipeline.handle(exchange(request(LOCAL_QNAME)))
                .toCompletableFuture().join();

        assertEquals(0, upstreamCalls.get(), "命中本地 Zone 后不得进入上游");
        assertTrue(response.authoritative(), "Zone 命中必须保持 AA=1 原有逻辑");
        assertFalse(response.recursionAvailable(),
                "权威应答不经递归获得，RA 必须强制为 0（与全局开关无关）");

        Message wire = encode(response, request(LOCAL_QNAME));
        assertTrue(wire.getHeader().getFlag(Flags.AA), "wire 层 AA 必须为 1");
        assertFalse(wire.getHeader().getFlag(Flags.RA), "wire 层 RA 必须为 0");
        assertTrue(wire.getHeader().getFlag(Flags.QR), "位运算不得破坏 QR 标志");
        assertTrue(wire.getHeader().getFlag(Flags.RD), "位运算不得破坏 RD 回显");
    }

    private Optional<DnsResponse> zoneHitTarget(DnsRequest request) {
        return Optional.of(new DnsResponse(
                request.id(), DnsErrorCode.NOERROR,
                List.of(ResponseFactory.a(request.normalizedQname(), 60, "192.0.2.10")),
                false, null, 0, true));
    }

    // 测试场景：构造外部域名（www.google.com），开启递归——AA=0 且 RA=1
    @Test
    void externalMissWithRecursionEnabledSetsRaOne() throws IOException {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = pipeline(
                ResponseFactory.noerror("7", ResponseFactory.a(EXTERNAL_QNAME, 60, "8.8.8.8")),
                upstreamCalls);
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(request -> Optional.empty());

        DnsResponse response = pipeline.handle(exchange(request(EXTERNAL_QNAME)))
                .toCompletableFuture().join();

        assertEquals(1, upstreamCalls.get());
        assertFalse(response.authoritative(), "外部解析 AA=0（原有逻辑不变）");
        assertTrue(response.recursionAvailable(), "开启递归时外部解析 RA 必须为 1");

        Message wire = encode(response, request(EXTERNAL_QNAME));
        assertFalse(wire.getHeader().getFlag(Flags.AA), "wire 层 AA 必须为 0");
        assertTrue(wire.getHeader().getFlag(Flags.RA), "wire 层 RA 必须为 1");
    }

    // 测试场景：构造外部域名，关闭递归——直接 REFUSED（RFC 1034 §6.2），AA=0 RA=0，上游零调用
    @Test
    void recursionDisabledRefusesExternalWithRaZero() throws IOException {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = pipeline(
                ResponseFactory.noerror("7", ResponseFactory.a(EXTERNAL_QNAME, 60, "8.8.8.8")),
                upstreamCalls);
        pipeline.setRecursionEnabled(false);
        pipeline.setZoneResolver(request -> Optional.empty());

        DnsResponse response = pipeline.handle(exchange(request(EXTERNAL_QNAME)))
                .toCompletableFuture().join();

        assertEquals(0, upstreamCalls.get(), "关闭递归后不得进入上游转发");
        assertEquals(DnsErrorCode.REFUSED, response.rcode(), "未命中 Zone 必须直接拒绝");
        assertFalse(response.authoritative());
        assertFalse(response.recursionAvailable(), "REFUSED 应答 RA 必须为 0");

        Message wire = encode(response, request(EXTERNAL_QNAME));
        assertFalse(wire.getHeader().getFlag(Flags.AA));
        assertFalse(wire.getHeader().getFlag(Flags.RA), "wire 层 RA 必须为 0");
    }

    // 测试场景：关闭递归后本地 Zone 权威解析仍可用——AA=1 RA=0（权威服务不受递归开关影响）
    @Test
    void recursionDisabledStillServesZoneAuthoritative() throws IOException {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = pipeline(
                ResponseFactory.noerror("7", ResponseFactory.a(LOCAL_QNAME, 60, "8.8.8.8")),
                upstreamCalls);
        pipeline.setRecursionEnabled(false);
        pipeline.setZoneResolver(this::zoneHitTarget);

        DnsResponse response = pipeline.handle(exchange(request(LOCAL_QNAME)))
                .toCompletableFuture().join();

        assertEquals(0, upstreamCalls.get());
        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertTrue(response.authoritative(), "关闭递归不影响权威解析 AA=1");
        assertFalse(response.recursionAvailable());

        Message wire = encode(response, request(LOCAL_QNAME));
        assertTrue(wire.getHeader().getFlag(Flags.AA));
        assertFalse(wire.getHeader().getFlag(Flags.RA));
    }

    // 测试场景：查询外部域名两次触发缓存——两次 RA 一致且正确（出口校准防缓存污染）
    @Test
    void cachedUpstreamResponseKeepsRaConsistentAcrossTwoQueries() throws IOException {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(null, new SimpleTtlCache(1024, 300),
                request -> {
                    upstreamCalls.incrementAndGet();
                    return CompletableFuture.completedFuture(
                            ResponseFactory.noerror("7",
                                    ResponseFactory.a(EXTERNAL_QNAME, 60, "8.8.8.8")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(request -> Optional.empty());

        DnsResponse first = pipeline.handle(exchange(request(EXTERNAL_QNAME)))
                .toCompletableFuture().join();
        DnsResponse second = pipeline.handle(exchange(request(EXTERNAL_QNAME)))
                .toCompletableFuture().join();

        assertEquals(1, upstreamCalls.get(), "第二次查询必须命中缓存");
        assertTrue(second.fromCache(), "第二次查询必须标记 fromCache");
        assertTrue(first.recursionAvailable(), "实时转发应答 RA=1");
        assertTrue(second.recursionAvailable(),
                "缓存复用对象的 RA 必须经出口重新校准，与实时转发完全一致");

        Message firstWire = encode(first, request(EXTERNAL_QNAME));
        Message secondWire = encode(second, request(EXTERNAL_QNAME));
        assertTrue(firstWire.getHeader().getFlag(Flags.RA), "第一次 wire RA=1");
        assertTrue(secondWire.getHeader().getFlag(Flags.RA), "第二次 wire RA=1（缓存不污染标志位）");
        assertFalse(firstWire.getHeader().getFlag(Flags.AA));
        assertFalse(secondWire.getHeader().getFlag(Flags.AA));
    }

    // 测试场景：关闭递归后缓存中的上游数据不再对外服务——直接 REFUSED，防止绕过开关
    @Test
    void recursionDisabledIgnoresCacheAndRefuses() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(null, new SimpleTtlCache(1024, 300),
                request -> {
                    upstreamCalls.incrementAndGet();
                    return CompletableFuture.completedFuture(
                            ResponseFactory.noerror("7",
                                    ResponseFactory.a(EXTERNAL_QNAME, 60, "8.8.8.8")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(request -> Optional.empty());
        pipeline.handle(exchange(request(EXTERNAL_QNAME))).toCompletableFuture().join();

        pipeline.setRecursionEnabled(false);
        DnsResponse after = pipeline.handle(exchange(request(EXTERNAL_QNAME)))
                .toCompletableFuture().join();

        assertEquals(1, upstreamCalls.get(), "关闭递归后不得再次回源");
        assertEquals(DnsErrorCode.REFUSED, after.rcode(),
                "缓存中的上游数据不属于权威数据，关闭递归后必须拒绝");
        assertFalse(after.recursionAvailable());
    }

    // P0-6：合规开启且源 IP 命中 allowRecursion → 允许正常递归
    @Test
    void aclAllowsAuthorizedSource() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(null, null,
                request -> {
                    upstreamCalls.incrementAndGet();
                    return CompletableFuture.completedFuture(
                            ResponseFactory.noerror("7",
                                    ResponseFactory.a(EXTERNAL_QNAME, 60, "8.8.8.8")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(request -> Optional.empty());
        pipeline.setRecursionAcl(true, ClientMatcher.of("192.168.0.0/16"));

        DnsResponse response = pipeline.handle(
                        exchange(request(EXTERNAL_QNAME, "192.168.1.5")))
                .toCompletableFuture().join();

        assertEquals(1, upstreamCalls.get(), "命中 ACL 必须允许递归");
        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertTrue(response.recursionAvailable());
    }

    // P0-6：合规开启且源 IP 未命中 allowRecursion → REFUSED，上游零调用
    @Test
    void aclDeniesUnauthorizedSource() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(null, null,
                request -> {
                    upstreamCalls.incrementAndGet();
                    return CompletableFuture.completedFuture(
                            ResponseFactory.noerror("7",
                                    ResponseFactory.a(EXTERNAL_QNAME, 60, "8.8.8.8")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(request -> Optional.empty());
        pipeline.setRecursionAcl(true, ClientMatcher.of("192.168.0.0/16"));

        DnsResponse response = pipeline.handle(
                        exchange(request(EXTERNAL_QNAME, "10.0.0.1")))
                .toCompletableFuture().join();

        assertEquals(0, upstreamCalls.get(), "未命中 ACL 不得进入上游");
        assertEquals(DnsErrorCode.REFUSED, response.rcode());
        assertFalse(response.recursionAvailable());
    }

    // P0-6：合规开启但 allowRecursion 为空 → 全部拒绝
    @Test
    void emptyAclDeniesAllWhenCompliant() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(null, null,
                request -> {
                    upstreamCalls.incrementAndGet();
                    return CompletableFuture.completedFuture(
                            ResponseFactory.noerror("7",
                                    ResponseFactory.a(EXTERNAL_QNAME, 60, "8.8.8.8")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(request -> Optional.empty());
        pipeline.setRecursionAcl(true, null);

        DnsResponse response = pipeline.handle(exchange(request(EXTERNAL_QNAME)))
                .toCompletableFuture().join();

        assertEquals(0, upstreamCalls.get(), "空 ACL 必须全部拒绝");
        assertEquals(DnsErrorCode.REFUSED, response.rcode());
    }

    // P0-6：合规关闭时 ACL 不生效，即使配置了不匹配网段也允许所有源 IP 递归
    @Test
    void aclIgnoredWhenComplianceOff() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(null, null,
                request -> {
                    upstreamCalls.incrementAndGet();
                    return CompletableFuture.completedFuture(
                            ResponseFactory.noerror("7",
                                    ResponseFactory.a(EXTERNAL_QNAME, 60, "8.8.8.8")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(request -> Optional.empty());
        pipeline.setRecursionAcl(false, ClientMatcher.of("192.168.0.0/16"));

        DnsResponse response = pipeline.handle(
                        exchange(request(EXTERNAL_QNAME, "10.0.0.1")))
                .toCompletableFuture().join();

        assertEquals(1, upstreamCalls.get(), "合规关闭时 ACL 不得生效");
        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertTrue(response.recursionAvailable());
    }

    // P0-6：recursionEnabled=false 优先于 ACL，即使命中 allowRecursion 也拒绝
    @Test
    void globalRecursionDisabledWinsOverAcl() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(null, null,
                request -> {
                    upstreamCalls.incrementAndGet();
                    return CompletableFuture.completedFuture(
                            ResponseFactory.noerror("7",
                                    ResponseFactory.a(EXTERNAL_QNAME, 60, "8.8.8.8")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        pipeline.setRecursionEnabled(false);
        pipeline.setZoneResolver(request -> Optional.empty());
        pipeline.setRecursionAcl(true, ClientMatcher.of("192.168.0.0/16"));

        DnsResponse response = pipeline.handle(exchange(request(EXTERNAL_QNAME)))
                .toCompletableFuture().join();

        assertEquals(0, upstreamCalls.get(), "全局关闭必须优先于 ACL");
        assertEquals(DnsErrorCode.REFUSED, response.rcode());
        assertFalse(response.recursionAvailable());
    }

    // P0-6：ACL 不影响本地 Zone 权威解析
    @Test
    void aclDoesNotAffectZoneAuthoritative() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = pipeline(
                ResponseFactory.noerror("7", ResponseFactory.a(LOCAL_QNAME, 60, "8.8.8.8")),
                upstreamCalls);
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(this::zoneHitTarget);
        pipeline.setRecursionAcl(true, ClientMatcher.of("10.0.0.0/8"));

        DnsResponse response = pipeline.handle(
                        exchange(request(LOCAL_QNAME, "192.168.1.5")))
                .toCompletableFuture().join();

        assertEquals(0, upstreamCalls.get(), "Zone 权威解析不得受 ACL 影响");
        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertTrue(response.authoritative());
    }

    // ===================== B1：CUSTOM_CNAME 补全不得绕过递归 ACL / 全局递归关闭 =====================

    /** 恒命中 CUSTOM_CNAME 重写的过滤引擎桩（LOCAL_RULES 段）。 */
    private static final class CnameRewriteFilter implements FilterEngine {
        private final String target;

        CnameRewriteFilter(String target) {
            this.target = target;
        }

        @Override
        public FilterDecision evaluate(String normalizedQname) {
            return FilterDecision.DEFAULT;
        }

        @Override
        public FilterResult evaluateStage(DnsRequest request, FilterStage stage) {
            if (stage == FilterStage.LOCAL_RULES) {
                return new FilterResult.Blocked(FilterAction.customCname(target, 60),
                        "cname.example rule", "rewrite",
                        request.normalizedQname() + " " + target);
            }
            return FilterResult.allowed();
        }

        @Override
        public void reload() {
        }
    }

    private static DnsHandlerPipeline cnamePipeline(FilterEngine filter, AtomicInteger upstream) {
        return new DnsHandlerPipeline(filter, null,
                request -> {
                    upstream.incrementAndGet();
                    return CompletableFuture.completedFuture(
                            ResponseFactory.noerror("7",
                                    ResponseFactory.a("cdn.example.net", 60, "8.8.8.8")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
    }

    /** 断言响应只含 CNAME、不含任何上游地址记录。 */
    private static void assertCnameOnly(DnsResponse response, String target) {
        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertFalse(response.answers().isEmpty(), "本地 CNAME 必须回出");
        boolean sawCname = false;
        for (ResolvedRecord record : response.answers()) {
            assertFalse(record.type() == RecordType.A || record.type() == RecordType.AAAA,
                    "未授权/递归关闭时不得带回任何上游地址记录: " + record);
            if (record.type() == RecordType.CNAME) {
                sawCname = true;
                assertEquals(target, record.value(), "CNAME 目标必须是本地重写配置值");
            }
        }
        assertTrue(sawCname, "响应必须至少含一条 CNAME");
    }

    // B1 负例 1：合规开启 + allowRecursion=192.168.0.0/16 + CUSTOM_CNAME，
    // 未授权源（10.0.0.1）查询 → 上游零调用、仅回本地 CNAME、RA=0
    @Test
    void cnameFollowBlockedByRecursionAclForUnauthorizedSource() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = cnamePipeline(
                new CnameRewriteFilter("cdn.example.net"), upstreamCalls);
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(request -> Optional.empty());
        pipeline.setRecursionAcl(true, ClientMatcher.of("192.168.0.0/16"));

        DnsResponse response = pipeline.handle(
                        exchange(request("alias.example.com", "10.0.0.1")))
                .toCompletableFuture().join();

        assertEquals(0, upstreamCalls.get(),
                "B1 绕过封堵：未授权源经 CUSTOM_CNAME 补全不得发起上游递归");
        assertCnameOnly(response, "cdn.example.net");
        assertFalse(response.recursionAvailable(),
                "ACL 拒绝时 RA 必须校准为 0，不得对外声明可递归");
    }

    // B1 负例 2：recursionEnabled=false（全局关闭）+ 授权源 + CUSTOM_CNAME
    // → 上游零调用、仅回本地 CNAME（CNAME 补全同样受全局开关约束）
    @Test
    void cnameFollowBlockedWhenGlobalRecursionDisabled() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = cnamePipeline(
                new CnameRewriteFilter("cdn.example.net"), upstreamCalls);
        pipeline.setRecursionEnabled(false);
        pipeline.setZoneResolver(request -> Optional.empty());
        pipeline.setRecursionAcl(true, ClientMatcher.of("192.168.0.0/16"));

        DnsResponse response = pipeline.handle(
                        exchange(request("alias.example.com", "192.168.1.5")))
                .toCompletableFuture().join();

        assertEquals(0, upstreamCalls.get(),
                "B1 绕过封堵：recursionEnabled=false 时 CNAME 补全不得走上游");
        assertCnameOnly(response, "cdn.example.net");
        assertFalse(response.recursionAvailable(), "全局关闭时 RA 必须为 0");
    }

    // B1 回归：合规关闭（ACL 不启用）+ 默认递归开启 → CNAME 补全历史行为不变
    @Test
    void cnameFollowStillWorksWhenComplianceOffAndRecursionOn() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = cnamePipeline(
                new CnameRewriteFilter("cdn.example.net"), upstreamCalls);
        pipeline.setRecursionEnabled(true);
        pipeline.setZoneResolver(request -> Optional.empty());
        pipeline.setRecursionAcl(false, ClientMatcher.of("192.168.0.0/16"));

        DnsResponse response = pipeline.handle(
                        exchange(request("alias.example.com", "10.0.0.1")))
                .toCompletableFuture().join();

        assertEquals(1, upstreamCalls.get(),
                "合规关闭且递归开启时 CNAME 补全必须保持历史行为（走上游一次）");
        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        boolean sawAddress = response.answers().stream()
                .anyMatch(r -> r.type() == RecordType.A);
        assertTrue(sawAddress, "历史行为：补全应带回上游 A 记录");
    }
}