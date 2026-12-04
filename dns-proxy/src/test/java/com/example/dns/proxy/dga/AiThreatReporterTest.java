/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 */

package com.example.dns.proxy.dga;

import com.example.dns.proxy.dga.AiThreatReporter.ThreatRecord;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * AI 疑似威胁众包上报器单测（本地 HTTP 桩）：载荷隐私最小集（仅
 * domain+probability）、转义、批量触发、开关关闭零入队、队列满丢弃不阻塞、
 * 无 Key 静默弃批、拒绝响应弃批。
 */
class AiThreatReporterTest {

    private HttpServer stub;
    private final List<String> bodies = new CopyOnWriteArrayList<>();
    private final List<String> authHeaders = new CopyOnWriteArrayList<>();
    private final CountDownLatch firstBatch = new CountDownLatch(1);
    private volatile int responseCode = 202;

    private void startStub(int status) throws IOException {
        responseCode = status;
        stub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 16);
        stub.createContext("/api/v1/ai/report", this::handle);
        stub.start();
    }

    private void handle(HttpExchange exchange) throws IOException {
        String body = new String(exchange.getRequestBody().readAllBytes(),
                StandardCharsets.UTF_8);
        bodies.add(body);
        authHeaders.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
        firstBatch.countDown();
        byte[] payload = "{\"accepted\":1}".getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(responseCode, payload.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(payload);
        }
    }

    @AfterEach
    void tearDown() {
        if (stub != null) {
            stub.stop(0);
        }
    }

    private String stubBaseUrl() {
        return "http://127.0.0.1:" + stub.getAddress().getPort();
    }

    @Test
    void payloadContainsOnlyPrivacyAllowedFields() {
        String json = AiThreatReporter.buildPayload(List.of(
                new ThreatRecord("abc.zzcdnx.com", 0.99d),
                new ThreatRecord("x.y.ctydoh.cn", 0.9125d)));
        assertEquals("[{\"domain\":\"abc.zzcdnx.com\",\"probability\":0.990000},"
                + "{\"domain\":\"x.y.ctydoh.cn\",\"probability\":0.912500}]", json);
    }

    @Test
    void escapeNeutralizesHostileQname() {
        assertEquals("a\\\"b\\\\c", AiThreatReporter.escape("a\"b\\c"));
    }

    @Test
    void disabledReporterNeverEnqueues() throws IOException {
        startStub(202);
        try (AiThreatReporter reporter = new AiThreatReporter(
                () -> "yian-key", stubBaseUrl(), null, false, 100L)) {
            reporter.report("bad.zzcdnx.com", 0.99d);
            assertEquals(0, reporter.pending());
            reporter.flushNow();
            assertTrue(bodies.isEmpty(), "开关关闭时不得产生任何 HTTP 上报");
        }
    }

    @Test
    void queueFullDropsWithoutBlockingHotPath() {
        AiThreatReporter reporter = new AiThreatReporter(
                () -> "yian-key", "http://127.0.0.1:1", null, true, 3_600_000L);
        try {
            long start = System.nanoTime();
            for (int i = 0; i < AiThreatReporter.QUEUE_CAPACITY; i++) {
                reporter.report("d" + i + ".zzcdnx.com", 0.95d);
            }
            for (int i = 0; i < 10; i++) {
                reporter.report("overflow" + i + ".zzcdnx.com", 0.99d);
            }
            long elapsedMillis = (System.nanoTime() - start) / 1_000_000L;
            assertEquals(AiThreatReporter.QUEUE_CAPACITY, reporter.pending());
            assertEquals(10, reporter.droppedTotal());
            assertTrue(elapsedMillis < 2000,
                    "1010 次入队必须毫秒级完成（不得阻塞）: " + elapsedMillis + "ms");
        } finally {
            reporter.close();
        }
    }

    @Test
    void virtualThreadFlushesBatchWithBearer() throws Exception {
        startStub(202);
        AiThreatReporter reporter = new AiThreatReporter(
                () -> "yian-secret-key", stubBaseUrl(), null, true, 200L);
        try {
            reporter.start();
            reporter.report("vuq.x.cn", 0.99d);
            reporter.report("zwo.a.zzcdnx.com", 0.97d);
            assertTrue(firstBatch.await(10, TimeUnit.SECONDS), "周期冲刷必须在超时内触达端点");
            assertTrue(bodies.get(0).contains("\"domain\":\"zwo.a.zzcdnx.com\""), bodies.get(0));
            assertTrue(bodies.get(0).startsWith("["), bodies.get(0));
            assertEquals("Bearer yian-secret-key", authHeaders.get(0));
        } finally {
            reporter.close();
        }
    }

    @Test
    void noApiKeyDropsBatchSilently() {
        startStubNoop();
        AiThreatReporter reporter = new AiThreatReporter(
                () -> "", "http://127.0.0.1:1", null, true, 3_600_000L);
        try {
            reporter.report("x.cn", 0.99d);
            assertEquals(0, reporter.flushNow(), "无 Key 时批次应被丢弃（不发起连接）");
        } finally {
            reporter.close();
        }
    }

    @Test
    void rejectedBatchIsDiscardedNotRetried() throws Exception {
        startStub(500);
        AiThreatReporter reporter = new AiThreatReporter(
                () -> "yian-secret-key", stubBaseUrl(), null, true, 3_600_000L);
        try {
            reporter.report("x.cn", 0.99d);
            assertEquals(0, reporter.flushNow(), "被拒绝的批次直接丢弃（best-effort）");
            assertEquals(0, reporter.pending(), "弃批后队列应已排空，绝不堆积");
        } finally {
            reporter.close();
        }
    }

    private void startStubNoop() {
        // 本用例不发请求，占位保持断言意图清晰
    }
}