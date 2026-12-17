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
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.http.JsonSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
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
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P0-5 审计防删改端点验收：
 * <ul>
 *   <li>合规开启后 clear-query-log 不清 audit_logs；</li>
 *   <li>独立高危清空端点要求二次确认与双人审批，清空事件自身保留；</li>
 *   <li>链校验端点可发现篡改；</li>
 *   <li>合规关闭时高危端点拒绝，历史 clear-query-log 行为恢复。</li>
 * </ul>
 */
class AuditAntiTamperEndpointTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private DnsConfigManager configManager;
    private HttpClient client;
    private String baseUrl;
    private String adminToken;

    @BeforeEach
    void setUp() throws Exception {
        configManager = DnsConfigManager.fromFiles(tempDir.resolve("config.yaml"));
        configManager.load();
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .complianceEnabledSupplier(
                        () -> configManager.current().compliance().level2Enabled())
                .auditTrailFile(tempDir.resolve("audit_trail.log"))
                .open();
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .build();
        server.start();
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
        adminToken = login("admin", "admin");
        assertNotNull(adminToken);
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

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开启：clear-query-log 保留审计；高危清空需双人审批且清空事件保留；链校验可检测篡改")
    void complianceAuditClearAndVerifyFlow() throws Exception {
        assertTrue(persistence.auditLog().record("admin", "127.0.0.1",
                "SEED_EVENT", "test-target", "seed"));
        persistence.auditLog().flushNow();
        long before = persistence.auditCount();
        assertTrue(before >= 1);

        // 打开合规开关（热切换，不重启）
        assertEquals(200, send("PUT", "/api/config",
                "{\"compliance\":{\"level2Enabled\":true},"
                        + "\"web\":{\"tls\":{\"terminatedByProxy\":true}}}",
                adminToken).statusCode());
        assertTrue(configManager.current().compliance().level2Enabled());

        // clear-query-log 不得清 audit_logs
        assertEquals(200, send("POST", "/api/maintenance/clear-query-log", "", adminToken)
                .statusCode());
        assertTrue(persistence.auditCount() >= before,
                "合规开启时 clear-query-log 不得清除 audit_logs");

        // 单人不允许审批自己
        assertEquals(400, send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"admin\"}", adminToken).statusCode());

        // 二次确认 + 双人审批：清空事件自身保留
        HttpResponse<String> clear = send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"security-officer\","
                        + "\"approvalTime\":\"2026-12-17T10:00:00Z\",\"reason\":\"test\"}",
                adminToken);
        assertEquals(200, clear.statusCode(), clear.body());
        Map<?, ?> clearBody = json(clear);
        assertEquals(Boolean.TRUE, clearBody.get("ok"));
        assertEquals(1L, persistence.auditCount(), "清空后只能保留清空事件");
        AuditLogRecord event = persistence.auditLog().recent(1).get(0);
        assertEquals("AUDIT_LOG_CLEAR", event.action());
        assertTrue(event.details().contains("approver=security-officer"));

        // 链校验通过
        Map<?, ?> verify = json(get("/api/v1/logs/audit/verify", adminToken));
        assertEquals(Boolean.TRUE, verify.get("intact"), String.valueOf(verify));

        // 直接篡改清空事件 → 链校验必须失败
        persistence.storage().executeWrite(connection -> {
            try (var statement = connection.createStatement()) {
                return statement.executeUpdate(
                        "UPDATE audit_logs SET details='tampered' WHERE action='AUDIT_LOG_CLEAR'");
            }
        });
        Map<?, ?> broken = json(get("/api/v1/logs/audit/verify", adminToken));
        assertEquals(Boolean.FALSE, broken.get("intact"), String.valueOf(broken));
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规关闭：高危审计清空端点拒绝，clear-query-log 恢复历史清空行为")
    void complianceOffRestoresLegacyClear() throws Exception {
        assertTrue(persistence.auditLog().record("admin", "127.0.0.1",
                "LEGACY_EVENT", "test-target", "legacy"));
        persistence.auditLog().flushNow();
        assertTrue(persistence.auditCount() >= 1);

        assertEquals(400, send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"security-officer\"}", adminToken).statusCode());
        assertEquals(200, send("POST", "/api/maintenance/clear-query-log", "", adminToken)
                .statusCode());
        assertEquals(0L, persistence.auditCount(), "合规关闭时必须恢复旧清空行为");
        assertFalse(java.nio.file.Files.exists(tempDir.resolve("audit_trail.log")),
                "合规关闭时不得写 append-only 审计文件");
    }

    // ===================== 辅助 =====================

    private String login(String username, String password) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-Proto", "https")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", username, "password", password)),
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        return String.valueOf(json(response).get("token"));
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .header("X-Forwarded-Proto", "https")
                .GET()
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String path, String jsonBody, String token)
            throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .header("X-Forwarded-Proto", "https")
                .method(method, HttpRequest.BodyPublishers.ofString(
                        jsonBody == null ? "" : jsonBody, StandardCharsets.UTF_8))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private Map<?, ?> json(HttpResponse<String> response) throws Exception {
        return JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)),
                Map.class);
    }
}