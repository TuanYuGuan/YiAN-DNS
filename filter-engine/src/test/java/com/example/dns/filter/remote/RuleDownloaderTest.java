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

package com.example.dns.filter.remote;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleDownloaderTest {

    @Test
    void 识别hosts与adblock格式() {
        assertEquals(RuleFormat.HOSTS,
                RuleFormatDetector.detect("0.0.0.0 ads.example.com\n"));
        assertEquals(RuleFormat.ADBLOCK,
                RuleFormatDetector.detect("! header\n||ads.example.com^\n"));
        assertEquals(RuleFormat.DOMAINS,
                RuleFormatDetector.detect("ads.example.com\ntracker.example.net\n"));
        assertEquals(RuleFormat.MIXED,
                RuleFormatDetector.detect("0.0.0.0 ads.example.com\n||tracker.example.net^\n"));
    }

    @Test
    void 非HTTP地址被拒绝() {
        assertThrows(IllegalArgumentException.class,
                () -> new RemoteRuleSource("x", "file:///etc/passwd", "blocklist", 60, true));
        assertThrows(IllegalArgumentException.class,
                () -> new RemoteRuleSource("x", "ftp://example.com/rules.txt", "blocklist", 60, true));
    }

    @Test
    void 下载失败后重试成功并识别格式() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/rules.txt", exchange -> {
            if (requests.incrementAndGet() == 1) {
                exchange.sendResponseHeaders(503, -1);
                exchange.close();
                return;
            }
            byte[] body = ("0.0.0.0 ads.example.com\n127.0.0.1 tracker.example.com\n")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try (RuleDownloader downloader = new RuleDownloader(3, 1024 * 1024)) {
            RemoteRuleSource source = new RemoteRuleSource("test-source",
                    "http://127.0.0.1:" + server.getAddress().getPort() + "/rules.txt",
                    "blocklist", 60, true);
            RuleDownloader.DownloadResult result = downloader.fetch(source)
                    .get(10, TimeUnit.SECONDS);
            assertTrue(result.success(), result.error());
            assertEquals(2, result.attempts());
            assertEquals(RuleFormat.HOSTS, result.format());
            assertTrue(result.content().contains("ads.example.com"));
            assertEquals(2, requests.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void 并发下载全部源且单个失败不影响其他源() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/ok.txt", exchange -> {
            byte[] body = "ads.example.com\n".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.createContext("/bad.txt", exchange -> {
            exchange.sendResponseHeaders(404, -1);
            exchange.close();
        });
        server.start();
        try (RuleDownloader downloader = new RuleDownloader(1, 1024 * 1024)) {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            List<RuleDownloader.DownloadResult> results = downloader.fetchAll(List.of(
                    new RemoteRuleSource("ok", base + "/ok.txt", "blocklist", 60, true),
                    new RemoteRuleSource("bad", base + "/bad.txt", "blocklist", 60, true)
            )).get(10, TimeUnit.SECONDS);
            assertEquals(2, results.size());
            assertTrue(results.get(0).success());
            assertFalse(results.get(1).success());
            assertEquals(RuleFormat.DOMAINS, results.get(0).format());
        } finally {
            server.stop(0);
        }
    }
}