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

package com.example.dns.web;

import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.http.JsonSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * 「清除保存数据」端到端回归（v1.1.5-Beta2 用户报告修复锁）：接入真实
 * {@link SqlitePersistenceService} 后，单端点 {@code POST /api/maintenance/
 * clear-query-log} 必须清光综合日志四表——重点是「AI 疑似威胁」{@code ai_dga_logs}
 * （旧实现只清 query_logs + audit_logs，该 Tab 永远清不掉）。
 */
class MaintenanceSixTablesClearTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private HttpClient client;
    private String baseUrl;
    private String token;

    /** 可抛受检异常的计数供给（DAO countAll 声明 throws SQLException）。 */
    @FunctionalInterface
    private interface Counting {
        long get() throws Exception;
    }

    @BeforeEach
    void setUp() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .open();
        DnsConfigManager configManager = DnsConfigManager.fromFiles();
        configManager.load();
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .sqlitePersistence(persistence)
                .build();
        server.start();
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
        token = login();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
        }
        if (persistence != null) {
            persistence.close();
        }
    }

    private String login() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", "admin", "password", "admin")),
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)),
                Map.class);
        Object issued = body.get("token");
        assertNotNull(issued, "login 响应应包含 token");
        return issued.toString();
    }

    private static long count(Counting counter) {
        try {
            return counter.get();
        } catch (Exception e) {
            throw new AssertionError("countAll 失败", e);
        }
    }

    /** 等待后台刷盘线程把入队条目落盘（异步链路无同步写入口，轮询确定性收敛）。 */
    private void awaitFlushed(long expected, Counting counter) throws InterruptedException {
        for (int i = 0; i < 100; i++) {
            if (count(counter) >= expected) {
                return;
            }
            Thread.sleep(50);
        }
        fail("后台刷盘超时未落盘，当前计数 " + count(counter) + " < " + expected);
    }

    @Test
    @DisplayName("clear-query-log 联动清空综合日志四表（含 AI 疑似威胁 ai_dga_logs）")
    void clearQueryLogEndpointEmptiesUnifiedLogTables() throws Exception {
        long now = System.currentTimeMillis();
        persistence.errorLog().error("java.io.IOException", "clear-me-error");
        persistence.runtimeLog().info("TEST_EVENT", "clear-me-runtime");
        assertTrue(persistence.slowLog().maybeRecord(now, "192.0.2.5",
                "slow-clear.example.com", "A", 900), "慢日志应过阈值入队");
        assertTrue(persistence.aiDgaLog().record("192.0.2.5", "dga-clear.example.cn", 0.99),
                "AI 疑似威胁应入队");
        awaitFlushed(1, () -> persistence.errorLog().countAll());
        awaitFlushed(1, () -> persistence.runtimeLog().countAll());
        awaitFlushed(1, () -> persistence.slowLog().countAll());
        awaitFlushed(1, () -> persistence.aiDgaLog().countAll());

        HttpRequest request = HttpRequest.newBuilder(
                        URI.create(baseUrl + "/api/maintenance/clear-query-log"))
                .header("Authorization", "Bearer " + token)
                .POST(HttpRequest.BodyPublishers.noBody())
                .build();
        HttpResponse<String> response =
                client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "清除端点应成功: " + response.body());

        // clear-query-log 同步持写锁执行 DELETE，响应返回即落库完成，可直接断言
        assertEquals(0L, count(() -> persistence.errorLog().countAll()));
        assertEquals(0L, count(() -> persistence.runtimeLog().countAll()));
        assertEquals(0L, count(() -> persistence.slowLog().countAll()));
        assertEquals(0L, count(() -> persistence.aiDgaLog().countAll()),
                "「清除保存数据」必须清空综合日志「AI 疑似威胁」表（用户报告根因回归锁）");
    }
}