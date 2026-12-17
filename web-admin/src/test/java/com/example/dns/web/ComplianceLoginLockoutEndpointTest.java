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
import com.example.dns.web.auth.LoginRateLimiter;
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
 * 等保二级登录锁定端到端验收（真实 HttpServer + 临时 SQLite/临时 config.yaml）：
 * <ol>
 *   <li>开启合规后：(username, ip) 连续失败 5 次 → 第 6 次 429，Retry-After=300；</li>
 *   <li>锁定期间即使密码正确也返回 429（不泄露账号/IP 锁定细节）；</li>
 *   <li>被锁定账号已签发的 API Token 不受影响（仍可正常调用受保护接口）；</li>
 *   <li>关闭合规：账号锁定立即不再生效，正确密码可登录；</li>
 *   <li>关闭合规：IP 维度回归 5 次/60s，Retry-After=60。</li>
 * </ol>
 * IP 频控实例关闭内网豁免（测试从 127.0.0.1 发起），账号维度本身不豁免。
 */
class ComplianceLoginLockoutEndpointTest {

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

        // 测试用频控实例：关闭内网/回环豁免，确保 127.0.0.1 可触发 IP 维度
        LoginRateLimiter legacy = new LoginRateLimiter(5, 60_000L, false, false);
        LoginRateLimiter compliance = new LoginRateLimiter(5,
                LoginRateLimiter.COMPLIANCE_WINDOW_MS, false, true);
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .loginLimiters(legacy, compliance)
                .build();
        server.start();
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
        HttpResponse<String> adminLogin = login("admin", "admin");
        assertEquals(200, adminLogin.statusCode(), "默认管理员 admin/admin 应可登录");
        adminToken = String.valueOf(json(adminLogin).get("token"));
        assertNotNull(adminToken, "管理员会话 Token 不能为空");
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
    @Timeout(value = 120, unit = TimeUnit.SECONDS)
    @DisplayName("合规开关热切换：账号锁定 300s/Token 不受影响/关闭回归 60s")
    void accountLockoutAndTokenIsolation() throws Exception {
        // 1) 关闭状态创建被攻击账号，并签发一枚 API Token（用于验证 Token 不受锁定影响）
        long userId = createUser("lock-target", "Abcdefg1");
        String apiToken = issueApiToken(userId);
        assertEquals(200, get("/api/status", apiToken).statusCode(), "Token 初始可用");

        // 2) 打开合规开关（无需重启）
        assertEquals(200, send("PUT", "/api/config",
                "{\"compliance\":{\"level2Enabled\":true},"
                + "\"web\":{\"tls\":{\"terminatedByProxy\":true}}}", adminToken).statusCode());

        // 3) (username, ip) 连续失败 5 次
        for (int i = 0; i < 5; i++) {
            assertEquals(401, login("lock-target", "WrongPass1!").statusCode(),
                    "第 " + (i + 1) + " 次错误密码应为 401");
        }

        // 4) 第 6 次：正确密码也返回 429，Retry-After=300（不泄露锁定维度）
        HttpResponse<String> blocked = login("lock-target", "Abcdefg1");
        assertEquals(429, blocked.statusCode(), "第 6 次必须被账号维度锁定");
        assertEquals("300", blocked.headers().firstValue("Retry-After").orElse(""));
        // 再试一次错误密码仍 429
        assertEquals(429, login("lock-target", "WrongPass1!").statusCode(),
                "锁定期间必须持续拒绝");

        // 5) 已签发的 API Token 不受登录锁定影响（锁定仅作用于登录入口）
        assertEquals(200, get("/api/status", apiToken).statusCode(),
                "账号锁定不得吊销/拒绝已签发 API Token");

        // 6) 关闭开关：账号维度立即不再生效，正确密码可登录（热切换回滚）
        assertEquals(200, send("PUT", "/api/config",
                "{\"compliance\":{\"level2Enabled\":false}}", adminToken).statusCode());
        assertEquals(200, login("lock-target", "Abcdefg1").statusCode(),
                "关闭后账号锁定必须不再生效");

        // 7) 关闭状态 IP 维度回归：5 次失败 → 第 6 次 429 + Retry-After 60
        for (int i = 0; i < 5; i++) {
            assertEquals(401, login("lock-target", "WrongPass1!").statusCode());
        }
        HttpResponse<String> ipBlocked = login("lock-target", "WrongPass1!");
        assertEquals(429, ipBlocked.statusCode(), "关闭状态 IP 频控必须生效");
        assertEquals("60", ipBlocked.headers().firstValue("Retry-After").orElse(""));
    }

    // ===================== 辅助 =====================

    private long createUser(String username, String password) throws Exception {
        HttpResponse<String> response = send("POST", "/api/v1/admin/users",
                JsonSupport.write(Map.of("username", username, "password", password,
                        "role", "VIEWER", "mustChangePassword", false)), adminToken);
        assertEquals(201, response.statusCode(), "创建用户应成功: " + response.body());
        return ((Number) json(response).get("id")).longValue();
    }

    private String issueApiToken(long userId) throws Exception {
        HttpResponse<String> created = send("POST",
                "/api/v1/admin/users/" + userId + "/tokens",
                "{\"tokenName\":\"lock-test\"}", adminToken);
        assertEquals(201, created.statusCode(), "API Token 签发应成功: " + created.body());
        String plaintext = String.valueOf(json(created).get("token"));
        assertTrue(plaintext.length() >= 40, "Token 明文长度异常");
        return plaintext;
    }

    private HttpResponse<String> login(String username, String password) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-Proto", "https")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", username, "password", password)),
                        StandardCharsets.UTF_8))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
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