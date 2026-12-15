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
import com.example.dns.config.PasswordHasher;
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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 强制改密安全闭环端到端测试（enforceInitialPasswordChange=true）：
 * <ol>
 *   <li>Token 场景：must_change_password=true 的用户用 Token 访问业务接口 → 409（红线3）；</li>
 *   <li>改密联动：其他 Session 失效、当前 Session 保持；</li>
 *   <li>审计：PASSWORD_CHANGE_REQUIRED_TRIGGERED（弹窗出现）与 PASSWORD_CHANGED（完成）落库。</li>
 * </ol>
 */
class ForcePasswordChangeTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private HttpClient client;
    private String baseUrl;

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
                .queryLog(QueryLogService.inMemory(50))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .enforceInitialPasswordChange(true)
                .build();
        server.start();
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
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
    @DisplayName("Token 场景：must_change_password=true 时 Token 访问业务接口返回 409")
    void tokenBlockedWhilePasswordChangeRequired() throws Exception {
        String session = login("admin", "admin");
        assertNotNull(session);
        // 先改密解除强制标记，才能访问生成 Token 的 SUPER_ADMIN 接口
        assertEquals(200, post("/api/v1/admin/users/change-password",
                "{\"oldPassword\":\"admin\",\"newPassword\":\"NewP@ssw0rd2026\"}", session).statusCode());

        long adminId = persistence.userStore().findByUsername("admin").id();
        HttpResponse<String> created = post("/api/v1/admin/users/" + adminId + "/tokens",
                "{\"tokenName\":\"force-change-ci\"}", session);
        assertEquals(201, created.statusCode(), "改密后应能生成 Token");
        String apiToken = String.valueOf(json(created).get("token"));
        assertEquals(200, get("/api/status", apiToken).statusCode(), "mustChange=false 时 Token 可访问");

        // 把 admin 的强制改密标记置回 true（模拟待改密态）
        persistence.userStore().updatePassword(adminId,
                PasswordHasher.hash("NewP@ssw0rd2026"), true);

        HttpResponse<String> blocked = get("/api/status", apiToken);
        assertEquals(409, blocked.statusCode(), "mustChange=true 时 Token 访问业务接口必须 409");
        assertEquals("PASSWORD_CHANGE_REQUIRED", json(blocked).get("code"));
        // 改密接口对 Token 同样豁免
        assertEquals(400, post("/api/v1/admin/users/change-password",
                "{\"oldPassword\":\"wrong\",\"newPassword\":\"AnotherP@ss2026\","
                        + "\"confirmNewPassword\":\"AnotherP@ss2026\"}", apiToken).statusCode(),
                "改密接口应豁免 409（此处因旧密码错误返回 400）");
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("改密联动其他 Session 失效、当前保持，并写入 PASSWORD_CHANGE_* 审计")
    void changePasswordInvalidatesOtherSessionsAndAudits() throws Exception {
        String token1 = login("admin", "admin");
        String token2 = login("admin", "admin");
        assertNotNull(token1);
        assertNotNull(token2);

        // me 触发 PASSWORD_CHANGE_REQUIRED_TRIGGERED（弹窗出现审计）
        assertEquals(200, get("/api/auth/me", token1).statusCode());
        assertTrue(awaitAudit("PASSWORD_CHANGE_REQUIRED_TRIGGERED"),
                "me 返回待改密=true 必须写 PASSWORD_CHANGE_REQUIRED_TRIGGERED 审计");

        HttpResponse<String> resp = post("/api/v1/admin/users/change-password",
                "{\"oldPassword\":\"admin\",\"newPassword\":\"NewP@ssw0rd2026\","
                        + "\"confirmNewPassword\":\"NewP@ssw0rd2026\","
                        + "\"invalidateOtherSessions\":true}", token1);
        assertEquals(200, resp.statusCode(), "改密应成功: " + resp.body());

        assertEquals(200, get("/api/status", token1).statusCode(), "当前 Session 保持");
        assertEquals(401, get("/api/status", token2).statusCode(), "其他 Session 必须失效");
        assertTrue(awaitAudit("PASSWORD_CHANGED"), "改密完成必须写 PASSWORD_CHANGED 审计");
    }

    // ===================== 辅助 =====================

    private boolean awaitAudit(String action) throws Exception {
        long deadline = System.currentTimeMillis() + 10_000L;
        while (System.currentTimeMillis() < deadline) {
            List<AuditLogRecord> recent = persistence.auditLog().recent(300);
            for (AuditLogRecord record : recent) {
                if (action.equals(record.action())) {
                    return true;
                }
            }
            Thread.sleep(100);
        }
        return false;
    }

    private String login(String username, String password) throws Exception {
        HttpResponse<String> resp = post("/api/auth/login",
                JsonSupport.write(Map.of("username", username, "password", password)), null);
        if (resp.statusCode() != 200) {
            return null;
        }
        return String.valueOf(json(resp).get("token"));
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .GET().build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, String body, String token) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private Map<?, ?> json(HttpResponse<String> response) throws Exception {
        return JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)),
                Map.class);
    }
}