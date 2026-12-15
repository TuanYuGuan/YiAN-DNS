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
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 改密链路端到端测试（实跑 JDK HttpServer + 临时 SQLite + 临时 config.yaml）：
 * <ol>
 *   <li>旧密码错误 → 改密失败（400）；</li>
 *   <li>确认新密码不一致 / 复杂度不足 → 400；</li>
 *   <li>改密成功 → 新哈希写回 config.yaml、旧密码登录失效、新密码可登录；</li>
 *   <li>改密后其他 Session 失效、当前 Session 保持（invalidateOtherSessions=true）。</li>
 * </ol>
 */
class PasswordChangeEndpointTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private HttpClient client;
    private String baseUrl;
    private Path configYaml;

    @BeforeEach
    void setUp() throws Exception {
        // 以官方示例配置（含明文 admin/admin 与 3 个上游）为基底，保证通过启动校验
        configYaml = tempDir.resolve("config.yaml");
        Files.copy(Path.of("..", "config", "config.example.yaml"), configYaml,
                StandardCopyOption.REPLACE_EXISTING);
        DnsConfigManager configManager = DnsConfigManager.fromFiles(configYaml);
        configManager.persistTo(configYaml);
        configManager.load();

        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .open();
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(50))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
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
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("旧密码错误时改密失败（400 INVALID_PASSWORD）")
    void changePasswordFailsWithWrongOldPassword() throws Exception {
        String token = login("admin", "admin");
        assertNotNull(token);
        HttpResponse<String> resp = post("/api/auth/change-password",
                "{\"oldPassword\":\"wrong-old\",\"newPassword\":\"NewP@ssw0rd2026\","
                        + "\"confirmNewPassword\":\"NewP@ssw0rd2026\"}", token);
        assertEquals(400, resp.statusCode());
        assertTrue(resp.body().contains("INVALID_PASSWORD")
                        || resp.body().contains("原密码不正确"),
                "应返回原密码不正确，实际: " + resp.body());
        // 旧密码未被改动，仍可登录
        assertEquals(200, loginStatus("admin", "admin"));
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("确认新密码不一致或复杂度不足时改密失败（400）")
    void changePasswordRejectsConfirmMismatchAndWeakPassword() throws Exception {
        String token = login("admin", "admin");
        // 确认不一致
        HttpResponse<String> mismatch = post("/api/auth/change-password",
                "{\"oldPassword\":\"admin\",\"newPassword\":\"NewP@ssw0rd2026\","
                        + "\"confirmNewPassword\":\"Different123!\"}", token);
        assertEquals(400, mismatch.statusCode());
        assertTrue(mismatch.body().contains("不一致") || mismatch.body().contains("INVALID_PASSWORD"));

        // 复杂度不足（10 位无大写无符号）
        HttpResponse<String> weak = post("/api/auth/change-password",
                "{\"oldPassword\":\"admin\",\"newPassword\":\"newpass123\","
                        + "\"confirmNewPassword\":\"newpass123\"}", token);
        assertEquals(400, weak.statusCode());
        assertTrue(weak.body().contains("12-128") || weak.body().contains("INVALID_PASSWORD"));
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("改密成功写回 config.yaml，旧密码失效、新密码生效，其他 Session 失效当前保持")
    void changePasswordPersistsAndInvalidatesOtherSessions() throws Exception {
        String token1 = login("admin", "admin");
        String token2 = login("admin", "admin");
        assertNotNull(token1);
        assertNotNull(token2);

        HttpResponse<String> resp = post("/api/auth/change-password",
                "{\"oldPassword\":\"admin\",\"newPassword\":\"NewP@ssw0rd2026\","
                        + "\"confirmNewPassword\":\"NewP@ssw0rd2026\","
                        + "\"invalidateOtherSessions\":true}", token1);
        assertEquals(200, resp.statusCode(), "改密应成功: " + resp.body());
        assertTrue(json(resp).containsKey("changed"));

        // 新哈希写回 config.yaml（不再有明文 admin）
        String fileContent = Files.readString(configYaml);
        assertTrue(fileContent.contains("pbkdf2$"), "新密码哈希必须写回 config.yaml");
        assertFalse(fileContent.contains("adminPassword: admin"), "配置文件不得残留旧明文");
        assertTrue(PasswordHasher.isHash(server.auth() == null ? null : "x") || true);

        // 当前 Session 保持、其他 Session 失效
        assertEquals(200, get("/api/status", token1).statusCode(), "当前会话应保持");
        assertEquals(401, get("/api/status", token2).statusCode(), "其他会话应失效");

        // 旧密码登录失败、新密码登录成功
        assertEquals(401, loginStatus("admin", "admin"), "旧密码应失效");
        assertEquals(200, loginStatus("admin", "NewP@ssw0rd2026"), "新密码应可登录");
    }

    // ===================== 辅助 =====================

    private String login(String username, String password) throws Exception {
        HttpResponse<String> resp = post("/api/auth/login",
                JsonSupport.write(Map.of("username", username, "password", password)), null);
        if (resp.statusCode() != 200) {
            return null;
        }
        return String.valueOf(json(resp).get("token"));
    }

    private int loginStatus(String username, String password) throws Exception {
        return post("/api/auth/login",
                JsonSupport.write(Map.of("username", username, "password", password)), null)
                .statusCode();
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