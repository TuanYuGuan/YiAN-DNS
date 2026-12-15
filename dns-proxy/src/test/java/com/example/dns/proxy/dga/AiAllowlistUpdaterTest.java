/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 */

package com.example.dns.proxy.dga;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * AI 拦截白名单拉取器单测（本地 HTTP 桩）：条目计数与后缀匹配语义、
 * ETag/304 协商、404 空表、离线缓存回读、无 Key 静默跳过。
 */
class AiAllowlistUpdaterTest {

    @TempDir
    Path aiDir;

    private Stub stub;

    @BeforeEach
    void setUp() throws IOException {
        stub = new Stub();
    }

    @AfterEach
    void tearDown() {
        if (stub != null) {
            stub.close();
        }
    }

    private AiAllowlistUpdater updater(String apiKey) {
        return new AiAllowlistUpdater(() -> apiKey, stub.baseUrl(), aiDir, null, null, 24);
    }

    @Test
    void loadsCountersAndMatchesSuffixSemantics() {
        stub.body = "zzcdnx.com\n# 注释行\n*.cdn.example.com\n.dotted.tail.cn\n";
        try (AiAllowlistUpdater u = updater("k")) {
            assertTrue(u.check(), "200 拉取应成功");
            assertEquals(3, u.entryCount(), "注释不计入条目数");
            assertTrue(u.matches("a.zzcdnx.com"), "裸域条目覆盖子域");
            assertTrue(u.matches("zzcdnx.com"), "裸域本身命中");
            assertFalse(u.matches("fakezzcdnx.com"), "非标签边界不得误命中");
            assertTrue(u.matches("deep.sub.cdn.example.com"), "* 前缀归一为后缀匹配");
            assertTrue(u.matches("cdn.example.com"), "通配符条目同时豁免本体域名");
            assertTrue(u.matches("dotted.tail.cn"));
            assertFalse(u.matches("xcdn.example.com"));
            assertTrue(u.matches("A.ZZCDNX.COM."), "大小写与尾点不敏感");
            assertNotEquals("", u.lastSyncAt());
        }
    }

    @Test
    void etagNegotiationAvoidsSecondFullBody() {
        stub.body = "one.cn\n";
        try (AiAllowlistUpdater u = updater("k")) {
            assertTrue(u.check());
            int hitsAfterFirst = stub.hits;
            assertTrue(u.check(), "同 ETag 应走 304 且计成功");
            assertEquals(hitsAfterFirst + 1, stub.hits, "第二次必须发起协商请求");
            assertEquals(1, u.entryCount(), "304 保留原集合");
            stub.etag = "\"e2\"";
            stub.body = "one.cn\ntwo.cn\n";
            assertTrue(u.check(), "ETag 变更需拉新表");
            assertEquals(2, u.entryCount());
        }
    }

    @Test
    void notFoundTreatedAsEmptyAllowlist() {
        stub.notFound = true;
        try (AiAllowlistUpdater u = updater("k")) {
            assertTrue(u.check(), "云端未保存过属合法空表，不算失败");
            assertEquals(0, u.entryCount());
            assertFalse(u.matches("any.com"));
        }
    }

    @Test
    void startLoadsLocalCacheForOfflineAvailability() throws IOException {
        Files.writeString(aiDir.resolve("ai-allowlist.txt"),
                "cached.example\n", StandardCharsets.UTF_8);
        stub.body = "cached.example\n";
        try (AiAllowlistUpdater u = updater("k")) {
            u.start();
            assertEquals(1, u.entryCount(), "启动即回读本地缓存（网络未达也可用）");
        }
    }

    @Test
    void missingApiAndKeySkipWithoutNetwork() {
        stub.failWith = 401;
        try (AiAllowlistUpdater u = updater("")) {
            assertFalse(u.check(), "无 Key 返回失败语义");
            assertEquals(0, stub.hits, "未绑定 Key 绝不发起请求");
        }
    }

    @Test
    void parseSkipsMalformedAndDeduplicates() {
        stub.body = "dup.cn\ndup.cn\n bad entry!\n*.ok.cn\n\n";
        try (AiAllowlistUpdater u = updater("k")) {
            assertTrue(u.check());
            assertEquals(2, u.entryCount(), "重复与可疑行不计入");
            assertTrue(u.matches("sub.ok.cn"));
        }
    }

    /** 白名单端点桩：text/plain + ETag/If-None-Match。 */
    private static final class Stub implements AutoCloseable {
        private final HttpServer server;
        volatile String body = "";
        volatile String etag = "\"e1\"";
        volatile int hits;
        volatile boolean notFound;
        volatile int failWith;

        Stub() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", this::handle);
            server.setExecutor(Executors.newCachedThreadPool());
            server.start();
        }

        String baseUrl() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        private void handle(HttpExchange exchange) throws IOException {
            hits++;
            try {
                if (!exchange.getRequestURI().getPath().endsWith("/api/v1/ai/allowlist")) {
                    exchange.sendResponseHeaders(404, -1);
                    return;
                }
                if (notFound) {
                    byte[] err = "{\"error\":\"ALLOWLIST_NOT_FOUND\"}"
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(404, err.length);
                    try (OutputStream out = exchange.getResponseBody()) {
                        out.write(err);
                    }
                    return;
                }
                if (failWith != 0) {
                    exchange.sendResponseHeaders(failWith, -1);
                    return;
                }
                String inm = exchange.getRequestHeaders().getFirst("If-None-Match");
                if (inm != null && inm.equals(etag)) {
                    exchange.sendResponseHeaders(304, -1);
                    return;
                }
                byte[] payload = body.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("ETag", etag);
                exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
                exchange.sendResponseHeaders(200, payload.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(payload);
                }
            } finally {
                exchange.close();
            }
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}