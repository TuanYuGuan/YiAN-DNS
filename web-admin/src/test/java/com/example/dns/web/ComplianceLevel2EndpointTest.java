/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 等保二级统一开关端到端验收（实跑 JDK HttpServer + 临时 SQLite/临时 config.yaml）：
 * <ol>
 *   <li>默认关闭：6 位历史口令可创建（回归旧行为）；</li>
 *   <li>PUT /api/config 打开开关（不重启）后立即生效；</li>
 *   <li>弱口令/短口令/用户名相同/两类口令创建一律 400，合规口令 201；</li>
 *   <li>开启后旧弱口令用户登录返回 passwordChangeRequired=true（引导改密，不失效）；</li>
 *   <li>再次关闭后同一用户登录恢复 passwordChangeRequired=false（热切换回滚）。</li>
 * </ol>
 * 本测试不开启强制改密闸门，避免影响创建/登录流程。
 */
class ComplianceLevel2EndpointTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private HttpClient client;
    private String baseUrl;
    private String adminToken;

    @BeforeEach
    void setUp() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .open();
        DnsConfigManager configManager = DnsConfigManager.fromFiles(
                tempDir.resolve("config.yaml"));
        configManager.load();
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
        assertNotNull(adminToken, "默认管理员 admin/admin 应可登录");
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
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规开关热切换：创建策略与登录引导改密即时生效/回滚")
    void level2SwitchTakesEffectWithoutRestart() throws Exception {
        // 1) 默认关闭：6 位历史口令可创建（向后兼容）
        assertEquals(201, createUser("legacy-weak", "abc123").statusCode());

        // 2) 打开开关（PUT /api/config，无需重启）
        HttpResponse<String> enable = send("PUT", "/api/config",
                "{\"compliance\":{\"level2Enabled\":true},"
                + "\"web\":{\"tls\":{\"terminatedByProxy\":true}}}", adminToken);
        assertEquals(200, enable.statusCode(), "开启合规开关必须成功: " + enable.body());
        Map<?, ?> current = json(get("/api/config", adminToken));
        assertTrue(String.valueOf(current).contains("level2Enabled=true"),
                "GET /api/config 必须回显开关已开启");

        // 3) 创建策略：四类拒绝 + 合规通过
        assertCreateRejected("weak-two", "abcdefg1", "两类口令必须拒绝");
        assertCreateRejected("short-one", "Ab1!", "短口令必须拒绝");
        assertCreateRejected("sameuser1", "Sameuser1", "与用户名相同必须拒绝");
        assertCreateRejected("weak-pass", "Passw0rd", "内置弱口令必须拒绝");
        assertEquals(201, createUser("strong-one", "Abcdefg1").statusCode(),
                "8 位三类合规口令必须放行");

        // 4) 登录：旧弱口令被引导改密；新合规口令不标记
        Map<?, ?> legacyLogin = loginBody("legacy-weak", "abc123");
        assertEquals(Boolean.TRUE, legacyLogin.get("passwordChangeRequired"),
                "开启后旧弱口令登录必须引导改密（不失效）");
        Map<?, ?> strongLogin = loginBody("strong-one", "Abcdefg1");
        assertEquals(Boolean.FALSE, strongLogin.get("passwordChangeRequired"),
                "合规且未过期口令不得标记改密");

        // 5) 关闭开关 → 旧弱口令恢复原行为（热切换回滚）
        assertEquals(200, send("PUT", "/api/config",
                "{\"compliance\":{\"level2Enabled\":false}}", adminToken).statusCode());
        Map<?, ?> legacyAgain = loginBody("legacy-weak", "abc123");
        assertEquals(Boolean.FALSE, legacyAgain.get("passwordChangeRequired"),
                "关闭开关后必须回归原行为");
    }

    // ===================== 辅助 =====================

    private HttpResponse<String> createUser(String username, String password) throws Exception {
        return send("POST", "/api/v1/admin/users",
                JsonSupport.write(Map.of("username", username, "password", password,
                        "role", "VIEWER", "mustChangePassword", false)), adminToken);
    }

    private void assertCreateRejected(String username, String password, String message)
            throws Exception {
        HttpResponse<String> response = createUser(username, password);
        assertEquals(400, response.statusCode(), message + ": " + response.body());
    }

    private Map<?, ?> loginBody(String username, String password) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-Proto", "https")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", username, "password", password)),
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "登录必须成功: " + response.body());
        return json(response);
    }

    private String login(String username, String password) throws Exception {
        Map<?, ?> body = loginBody(username, password);
        return String.valueOf(body.get("token"));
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