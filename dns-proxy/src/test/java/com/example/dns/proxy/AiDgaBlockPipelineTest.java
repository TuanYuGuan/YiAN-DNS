/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 */

package com.example.dns.proxy;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.config.AiDgaMode;
import com.example.dns.core.codec.DnsQueryBuilder;
import com.example.dns.core.exchange.DnsExchange;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.logging.QueryLogEntry;
import com.example.dns.logging.QueryLogWriter;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.proxy.dga.AiDgaFilterHandler;
import com.example.dns.proxy.dga.CnnInferenceEngine;
import com.example.dns.proxy.dga.CnnModelLoader;
import com.example.dns.proxy.dga.TestModels;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * AI 运行模式的流水线级 e2e（真实模型 golden 域名）：
 *
 * <ol>
 *   <li>BLOCK 命中高危 → 响应 NXDOMAIN、<b>上游 resolver 零调用</b>（阻断缓存与
 *       转发）、查询日志 blocked=true 且原因列「AI 拦截（疑似 DGA）」、
 *       指标 dns.query.blocked/ai.blocked 各 +1；</li>
 *   <li>OBSERVE 命中高危 → 正常回源放行、日志 blocked=false。</li>
 * </ol>
 */
class AiDgaBlockPipelineTest {

    private static final String HIGH_RISK = "qwertyuiopasdfghjklzxcvbnm.com";

    private static CnnInferenceEngine engine;

    @BeforeAll
    static void loadModel() throws IOException {
        Assumptions.assumeTrue(TestModels.isAvailable(),
                "jar 不再内置真权重：需 -Dyian.test.modelDir 或 DeepLearning/Out-Data");
        engine = new CnnInferenceEngine(TestModels.loadReal());
    }

    /** 捕获最后一条查询日志与上游调用次数。 */
    private static final class Recorder implements QueryLogWriter {
        final AtomicReference<QueryLogEntry> last = new AtomicReference<>();
        final AtomicInteger upstreamCalls = new AtomicInteger();

        @Override
        public void append(QueryLogEntry entry) {
            last.set(entry);
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    }

    private static DnsRequest request(String domain) {
        return new DnsRequest("req-mode", "127.0.0.1", domain, RecordType.A, true,
                System.currentTimeMillis(), DnsQueryBuilder.build(domain, RecordType.A));
    }

    private static DnsResponse run(AiDgaMode mode, Recorder recorder) {
        Function<DnsRequest, CompletionStage<DnsResponse>> resolver = req -> {
            recorder.upstreamCalls.incrementAndGet();
            return CompletableFuture.completedFuture(
                    ResponseFactory.noerror(req.id()));
        };
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(null, null, resolver,
                List.of(), List.of(), recorder, new InMemoryMetricsRegistry());
        AiDgaFilterHandler handler = new AiDgaFilterHandler(engine, null, true, 0.90);
        handler.updateMode(mode);
        pipeline.setAiDgaHandler(handler);
        DnsExchange exchange = new DnsExchange(request(HIGH_RISK),
                new InetSocketAddress("127.0.0.1", 5353));
        pipeline.handle(exchange).toCompletableFuture().join();
        return exchange.response();
    }

    /** 用例②：BLOCK 命中高危——NXDOMAIN + 不回源 + 日志「已拦截/AI 拦截（疑似 DGA）」。 */
    @Test
    void blockModeInterceptsHighRiskBeforeCacheAndUpstream() {
        Recorder recorder = new Recorder();
        DnsResponse response = run(AiDgaMode.BLOCK, recorder);

        assertEquals(DnsErrorCode.NXDOMAIN, response.rcode(), "拦截模式高危必须 NXDOMAIN");
        assertEquals(0, recorder.upstreamCalls.get(), "拦截必须阻断上游转发");
        QueryLogEntry entry = recorder.last.get();
        assertNotNull(entry, "拦截查询必须落查询日志");
        assertTrue(entry.blocked(), "查询日志状态列=已拦截");
        assertEquals("AI 拦截（疑似 DGA）", entry.matchedRule(), "查询日志原因列口径");
    }

    /** 用例①：OBSERVE 命中高危——放行（正常回源）、日志记为放行（AI_SUSPECT 观察）。 */
    @Test
    void observeModePassesHighRiskThrough() {
        Recorder recorder = new Recorder();
        DnsResponse response = run(AiDgaMode.OBSERVE, recorder);

        assertEquals(DnsErrorCode.NOERROR, response.rcode(), "观察模式绝不修改响应");
        assertEquals(1, recorder.upstreamCalls.get(), "观察模式正常放行到上游");
        QueryLogEntry entry = recorder.last.get();
        assertNotNull(entry);
        assertFalse(entry.blocked(), "观察模式日志不得记为已拦截");
    }
}