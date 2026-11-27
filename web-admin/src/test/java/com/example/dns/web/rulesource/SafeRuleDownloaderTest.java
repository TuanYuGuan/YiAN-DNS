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

package com.example.dns.web.rulesource;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 官方源安全下载器行为测试：拉取语义与内置列表 RuleDownloader 同款
 * （重定向跟随 + User-Agent + 暂时性失败重试），SSRF 校验由 SsrfProtectorTest 覆盖。
 */
class SafeRuleDownloaderTest {

    @TempDir
    Path tempDir;

    private HttpServer server;

    @AfterEach
    void stopStub() {
        if (server != null) {
            server.stop(0);
        }
    }

    /** 启动回环桩服务（回环地址经测试构造 SsrfProtector 放行），返回基址。 */
    private String startStub() throws IOException {
        server = HttpServer.create(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.start();
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private SafeRuleDownloader downloader() {
        return new SafeRuleDownloader(new SsrfProtector(null, true),
                SafeRuleDownloader.DEFAULT_MAX_BYTES, SafeRuleDownloader.DEFAULT_MAX_ATTEMPTS);
    }

    private static void respondText(com.sun.net.httpserver.HttpExchange exchange,
                                    int status, String text) throws IOException {
        byte[] body = text.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "text/plain; charset=utf-8");
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    private static void respondEmpty(com.sun.net.httpserver.HttpExchange exchange,
                                     int status) throws IOException {
        exchange.sendResponseHeaders(status, -1);
        exchange.close();
    }

    @Test
    void followsRedirectAndSendsUserAgent() throws Exception {
        String base = startStub();
        List<String> userAgents = new CopyOnWriteArrayList<>();
        server.createContext("/a", exchange -> {
            userAgents.add(exchange.getRequestHeaders().getFirst("User-Agent"));
            exchange.getResponseHeaders().add("Location", base + "/rules.txt");
            respondEmpty(exchange, 302);
        });
        server.createContext("/rules.txt", exchange -> {
            userAgents.add(exchange.getRequestHeaders().getFirst("User-Agent"));
            respondText(exchange, 200, "block.example\n");
        });
        Path target = tempDir.resolve("cache.rules");
        downloader().fetch(base + "/a", null, target);
        assertEquals("block.example\n", Files.readString(target),
                "302 重定向后的内容应被落盘（官方源 302 死锁修复）");
        assertEquals(2, userAgents.size(), "重定向前后两跳均应携带 User-Agent");
        assertEquals("YiANDNS-RuleDownloader/1.0", userAgents.get(0));
        assertEquals("YiANDNS-RuleDownloader/1.0", userAgents.get(1));
    }

    @Test
    void retriesTransientServerErrorsThenSucceeds() throws Exception {
        String base = startStub();
        AtomicInteger hits = new AtomicInteger();
        server.createContext("/rules.txt", exchange -> {
            if (hits.incrementAndGet() < 3) {
                respondEmpty(exchange, 503);
                return;
            }
            respondText(exchange, 200, "ok.example\n");
        });
        Path target = tempDir.resolve("cache.rules");
        downloader().fetch(base + "/rules.txt", null, target);
        assertEquals("ok.example\n", Files.readString(target));
        assertEquals(3, hits.get(), "503 属暂时性失败，应退避重试至成功");
    }

    @Test
    void retriesEmptyBodyThenSucceeds() throws Exception {
        String base = startStub();
        AtomicInteger hits = new AtomicInteger();
        server.createContext("/rules.txt", exchange -> {
            int n = hits.incrementAndGet();
            respondText(exchange, 200, n < 3 ? "" : "late.example\n");
        });
        Path target = tempDir.resolve("cache.rules");
        downloader().fetch(base + "/rules.txt", null, target);
        assertEquals("late.example\n", Files.readString(target));
        assertEquals(3, hits.get(), "空响应属暂时性失败，应重试");
    }

    @Test
    void givesUpAfterExhaustedRetries() throws Exception {
        String base = startStub();
        AtomicInteger hits = new AtomicInteger();
        server.createContext("/rules.txt", exchange -> {
            hits.incrementAndGet();
            respondEmpty(exchange, 503);
        });
        Path target = tempDir.resolve("cache.rules");
        DownloadException e = assertThrows(DownloadException.class,
                () -> downloader().fetch(base + "/rules.txt", null, target));
        assertTrue(e.getMessage().contains("重试 3 次后仍失败"),
                "耗尽次数后应汇总原因: " + e.getMessage());
        assertTrue(e.getMessage().contains("HTTP 503"),
                "失败消息应包含最后一次原因: " + e.getMessage());
        assertEquals(3, hits.get());
    }

    @Test
    void doesNotRetryClientErrors() throws Exception {
        String base = startStub();
        AtomicInteger hits = new AtomicInteger();
        server.createContext("/rules.txt", exchange -> {
            hits.incrementAndGet();
            respondEmpty(exchange, 400);
        });
        Path target = tempDir.resolve("cache.rules");
        DownloadException e = assertThrows(DownloadException.class,
                () -> downloader().fetch(base + "/rules.txt", null, target));
        assertTrue(e.getMessage().contains("HTTP 400"));
        assertEquals(1, hits.get(), "4xx 属确定性失败，不应重试");
    }

    @Test
    void rejectsOversizeWithoutRetry() throws Exception {
        String base = startStub();
        AtomicInteger hits = new AtomicInteger();
        server.createContext("/rules.txt", exchange -> {
            hits.incrementAndGet();
            respondText(exchange, 200, "x".repeat(64));
        });
        SafeRuleDownloader small = new SafeRuleDownloader(
                new SsrfProtector(null, true), 8, SafeRuleDownloader.DEFAULT_MAX_ATTEMPTS);
        Path target = tempDir.resolve("cache.rules");
        DownloadException e = assertThrows(DownloadException.class,
                () -> small.fetch(base + "/rules.txt", null, target));
        assertTrue(e.getMessage().contains("上限"));
        assertEquals(1, hits.get(), "超体积属确定性失败，不应重试");
    }

    @Test
    void rejectsInvalidProtocolBeforeRequest() {
        SafeRuleDownloader downloader = downloader();
        assertThrows(SsrfException.class,
                () -> downloader.fetch("ftp://example.com/rules.txt", null,
                        tempDir.resolve("cache.rules")),
                "非 http/https 应在首跳校验阶段即被拒绝");
    }
}