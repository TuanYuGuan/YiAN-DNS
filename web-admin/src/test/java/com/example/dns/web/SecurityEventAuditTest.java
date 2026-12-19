/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of the Mulan PSL v2 at:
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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-3 / H7：改密失败与安全策略拒绝纳入审计频控（仅 {@code level2Enabled=true} 生效）：
 * <ol>
 *   <li>改密失败（旧密码错误/口令策略拒绝）→ PASSWORD_CHANGE_FAILED 审计 +
 *       (username, ip) 频控（与登录共享 complianceLimiter：5 次/300s，第 6 次 429）；</li>
 *   <li>{@code HTTPS_REQUIRED} 400 / {@code LISTENER_NOT_SECURE} 403 →
 *       HTTPS_REQUIRED_REJECTED 审计（applySecurity 在 dispatch 前拒绝，绕过 afterHandler）；</li>
 *   <li>用户管理策略拒绝 / 审计高危清空参数非法 → POLICY_REJECTED 审计；</li>
 *   <li>合规关闭：不新增审计、不新增频控——连错 6 次仍 400，audit_logs 无新 action。</li>
 * </ol>
 * 全部事件经 SecurityAuditFilter → AuditLogService 哈希链（异步落库 → 轮询等待）。
 */
class SecurityEventAuditTest {

    @TempDir
    Path tempDir;

    private SqlitePersistenceService persistence;
    private WebAdminServer server;
    private HttpClient client;
    private String baseUrl;

    @BeforeEach
    void setUp() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("h7.db"))
                .cleanupOnStartup(false)
                .open();
        server = startServer(loadConfig(true));
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
            server = null;
        }
        if (persistence != null) {
            persistence.close();
            persistence = null;
        }
    }

    private DnsConfigManager loadConfig(boolean level2) throws Exception {
        Path cfg = tempDir.resolve("config-" + level2 + "-" + System.nanoTime() + ".yaml");
        String tls = level2 ? "  tls:\n    terminatedByProxy: true\n" : "";
        String compliance = level2 ? "compliance:\n  level2Enabled: true\n" : "";
        Files.writeString(cfg, """
                web:
                  bindAddress: 127.0.0.1
                  adminUsername: admin
                  adminPassword: admin
                %slogging:
                  queryLogEnabled: true
                %s""".formatted(tls, compliance), StandardCharsets.UTF_8);
        DnsConfigManager manager = DnsConfigManager.fromFiles(cfg);
        manager.load();
        return manager;
    }

    private WebAdminServer startServer(DnsConfigManager configManager) throws Exception {
        WebAdminServer adminServer = WebAdminServer.builder(
                        new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .build();
        adminServer.start();
        return adminServer;
    }

    // ===================== HTTP 辅助（反代模式需 X-Forwarded-Proto） =====================

    private String login() throws Exception {
        HttpResponse<String> response = send("POST", "/api/auth/login",
                JsonSupport.write(Map.of("username", "admin", "password", "admin")), null);
        assertEquals(200, response.statusCode(), "前置登录必须成功: " + response.body());
        return String.valueOf(JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)),
                Map.class).get("token"));
    }

    private HttpResponse<String> send(String method, String path, String body, String token)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-Proto", "https");
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        builder.method(method, HttpRequest.BodyPublishers.ofString(
                body == null ? "" : body, StandardCharsets.UTF_8));
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** GET（可不带 token，匿名请求也带 XFP 头以穿过 requireHttps）。 */
    private HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("X-Forwarded-Proto", "https");
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return client.send(builder.GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    // ===================== 审计断言辅助 =====================

    /** 轮询等待一条审计落库（VIP 队列异步刷盘，上限 5 秒）。 */
    private AuditLogRecord awaitAudit(String action) throws Exception {
        long deadline = System.currentTimeMillis() + 5_000L;
        while (System.currentTimeMillis() < deadline) {
            for (AuditLogRecord row : persistence.auditLog().recent(300)) {
                if (action.equals(row.action())) {
                    return row;
                }
            }
            Thread.sleep(100L);
        }
        throw new AssertionError("5 秒内未在 audit_logs 找到 action=" + action);
    }

    /** 断言审计中不存在指定 action（flushNow 后采样一次）。 */
    private void assertNoAudit(String action) throws Exception {
        persistence.auditLog().flushNow();
        for (AuditLogRecord row : persistence.auditLog().recent(300)) {
            assertFalse(action.equals(row.action()),
                    "合规关闭时不得新增审计 action=" + action + "，实际: " + row.action());
        }
    }

    // ===================== 1. 改密失败：审计 + 频控 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：改密旧密码错误 → 400 + PASSWORD_CHANGE_FAILED 审计")
    void changePasswordFailureWritesAuditWhenLevel2On() throws Exception {
        String token = login();
        HttpResponse<String> resp = send("POST", "/api/v1/admin/users/change-password",
                "{\"oldPassword\":\"wrong-old-pw\",\"newPassword\":\"NewP@ssw0rd2026\","
                        + "\"confirmNewPassword\":\"NewP@ssw0rd2026\"}", token);
        assertEquals(400, resp.statusCode(), "旧密码错误必须 400: " + resp.body());
        assertTrue(resp.body().contains("INVALID_PASSWORD"));

        AuditLogRecord audit = awaitAudit("PASSWORD_CHANGE_FAILED");
        assertEquals("admin", audit.username(), "必须记录会话操作者");
        assertEquals("127.0.0.1", audit.clientIp(), "必须记录客户端 IP");
        assertFalse(audit.details().toLowerCase(java.util.Locale.ROOT).contains("wrong-old-pw"),
                "审计详情绝不得回显口令");
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：改密连错 5 次后第 6 次 429（与登录共享 (username,ip) 频控）")
    void changePasswordRateLimitedAfterFiveFailuresWhenLevel2On() throws Exception {
        String token = login();
        String body = "{\"oldPassword\":\"wrong-pw\",\"newPassword\":\"NewP@ssw0rd2026\","
                + "\"confirmNewPassword\":\"NewP@ssw0rd2026\"}";
        for (int i = 1; i <= 5; i++) {
            HttpResponse<String> resp = send("POST",
                    "/api/v1/admin/users/change-password", body, token);
            assertEquals(400, resp.statusCode(),
                    "第 " + i + " 次改密失败必须 400（阈值内放行）: " + resp.body());
        }
        HttpResponse<String> blocked = send("POST",
                "/api/v1/admin/users/change-password", body, token);
        assertEquals(429, blocked.statusCode(),
                "第 6 次必须被频控拦截 429: " + blocked.body());
        assertTrue(blocked.body().contains("TOO_MANY_ATTEMPTS"));
        assertNotNull(blocked.headers().firstValue("Retry-After").orElse(null),
                "429 必须携带 Retry-After");

        // 频控拦截单独留痕 BRUTE_FORCE_BLOCKED（detail 含 password-change 标识）
        AuditLogRecord audit = awaitAudit("BRUTE_FORCE_BLOCKED");
        assertTrue(audit.details().contains("password-change"),
                "拦截详情必须标识改密通道: " + audit.details());
        // 5 次失败本体也必须全部落库
        long failures = persistence.auditLog().recent(300).stream()
                .filter(r -> "PASSWORD_CHANGE_FAILED".equals(r.action())).count();
        assertTrue(failures >= 5, "5 次改密失败必须全部留痕，实际: " + failures);
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规关：改密连错 6 次仍 400——不新增频控、不新增审计（历史回归）")
    void changePasswordLegacyBehaviorWhenLevel2Off() throws Exception {
        server.stop();
        server = startServer(loadConfig(false));
        baseUrl = "http://127.0.0.1:" + server.port();
        String token = login();
        String body = "{\"oldPassword\":\"wrong-pw\",\"newPassword\":\"NewP@ssw0rd2026\","
                + "\"confirmNewPassword\":\"NewP@ssw0rd2026\"}";
        for (int i = 1; i <= 6; i++) {
            HttpResponse<String> resp = send("POST",
                    "/api/v1/admin/users/change-password", body, token);
            assertEquals(400, resp.statusCode(),
                    "合规关闭时第 " + i + " 次必须保持历史 400（无频控）: " + resp.body());
        }
        assertNoAudit("PASSWORD_CHANGE_FAILED");
        assertNoAudit("BRUTE_FORCE_BLOCKED");
    }

    // ===================== 2. TLS 策略拒绝审计 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：明文请求访问反代模式管理面 → 400 + HTTPS_REQUIRED_REJECTED 审计")
    void httpsRequiredRejectionWritesTlsAudit() throws Exception {
        // 不带 X-Forwarded-Proto 的匿名请求（applySecurity 在 dispatch 前拒绝）
        HttpResponse<String> resp = client.send(HttpRequest.newBuilder(
                        URI.create(baseUrl + "/")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(400, resp.statusCode(), "明文请求必须被 HTTPS 策略拒绝");
        assertTrue(resp.body().contains("HTTPS_REQUIRED"));

        AuditLogRecord audit = awaitAudit("HTTPS_REQUIRED_REJECTED");
        assertTrue(audit.details().contains("HTTPS_REQUIRED"),
                "审计详情必须携带具体 code: " + audit.details());
    }

    // ===================== 3. 用户管理与高危清空策略拒绝审计 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：创建用户口令策略拒绝 → 400 + POLICY_REJECTED 审计")
    void userPolicyRejectionWritesAudit() throws Exception {
        String token = login();
        HttpResponse<String> resp = send("POST", "/api/v1/admin/users",
                JsonSupport.write(Map.of("username", "weak-user", "password", "abc123",
                        "role", "VIEWER", "mustChangePassword", false)), token);
        assertEquals(400, resp.statusCode(), "弱口令必须被策略拒绝: " + resp.body());
        assertTrue(resp.body().contains("INVALID_USER"));

        AuditLogRecord audit = awaitAudit("POLICY_REJECTED");
        assertTrue(audit.details().contains("INVALID_USER"),
                "审计详情必须携带具体 code: " + audit.details());
        assertEquals("admin", audit.username(), "必须记录操作者");
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：审计高危清空缺 confirm → 400 + POLICY_REJECTED 审计")
    void auditClearInvalidParamsWritesAudit() throws Exception {
        String token = login();
        HttpResponse<String> resp = send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":false}", token);
        assertEquals(400, resp.statusCode(), "缺 confirm 必须拒绝");
        assertTrue(resp.body().contains("CONFIRM_REQUIRED"));

        AuditLogRecord audit = awaitAudit("POLICY_REJECTED");
        assertTrue(audit.details().contains("CONFIRM_REQUIRED"),
                "审计详情必须携带具体 code: " + audit.details());
    }
}