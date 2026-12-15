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
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.auth.TokenCrypto;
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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 多用户 RBAC 与 API Token 端到端验收测试（实跑 JDK HttpServer + 临时 SQLite）：
 * <ol>
 *   <li>VIEWER 只读：读接口 200、写接口 403；</li>
 *   <li>Token 明文只在生成响应返回一次，数据库仅存 SHA-256 哈希；</li>
 *   <li>Token 撤销后再用即鉴权失败（401）；</li>
 *   <li>Token 调用权限以所属用户角色为准（VIEWER 的 Token 同样不能写）；</li>
 *   <li>非 SUPER_ADMIN 访问用户管理接口返回 403（对应前端隐藏「用户与权限」页签的后端兜底）。</li>
 * </ol>
 * 注：本测试不开启强制改密闸门（默认关闭），以免初始默认管理员的 mustChange 标志干扰后续用例。
 */
class UserTokenRbacEndpointTest {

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
        DnsConfigManager configManager = DnsConfigManager.fromFiles();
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
        assertNotNull(adminToken, "默认管理员 admin/admin 应可登录（向后兼容）");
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
    @DisplayName("VIEWER 可读但写接口返回 403")
    void viewerCanReadButWriteForbidden() throws Exception {
        long viewerId = createUser("viewer1", "viewer123", "VIEWER");
        assertTrue(viewerId > 0);
        String viewerToken = login("viewer1", "viewer123");
        assertNotNull(viewerToken);

        assertEquals(200, get("/api/status", viewerToken).statusCode(), "VIEWER 可查看状态");
        assertEquals(403, send("PUT", "/api/config", "{\"cache\":{\"maxEntries\":123}}",
                viewerToken).statusCode(), "VIEWER 改配置必须 403");
        assertEquals(403, send("PUT", "/api/config", "{\"logging\":{\"statsRetentionHours\":24}}",
                viewerToken).statusCode(), "VIEWER 写配置必须 403");
        assertEquals(403, send("POST", "/api/maintenance/clear-stats", "", viewerToken).statusCode(),
                "VIEWER 执行维护写操作必须 403");
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("Token 明文仅返回一次，数据库只存 SHA-256 哈希")
    void tokenPlaintextReturnedOnceAndOnlyHashStored() throws Exception {
        long adminId = userIdOf("admin");
        HttpResponse<String> created = send("POST", "/api/v1/admin/users/" + adminId + "/tokens",
                "{\"tokenName\":\"ci-pipeline\"}", adminToken);
        assertEquals(201, created.statusCode());
        Map<?, ?> createdBody = json(created);
        String plaintext = String.valueOf(createdBody.get("token"));
        assertFalse(plaintext.isBlank(), "生成响应必须包含一次性的 Token 明文");
        assertTrue(plaintext.length() >= 40, "Token 应为高熵长字符串，实际长度 " + plaintext.length());
        long tokenId = ((Number) createdBody.get("id")).longValue();

        // 列表接口绝不返回明文，也不返回哈希
        HttpResponse<String> list = get("/api/v1/admin/users/" + adminId + "/tokens", adminToken);
        assertEquals(200, list.statusCode());
        Map<?, ?> first = firstToken(json(list));
        assertEquals("ci-pipeline", first.get("tokenName"));
        assertFalse(first.containsKey("token"), "列表不得返回 Token 明文");
        assertFalse(first.containsKey("tokenHash"), "列表不得返回 Token 哈希");

        // 数据库只存哈希：按哈希可命中，按明文（哈希≠明文）查不到
        assertNotNull(persistence.userStore().findTokenByHash(TokenCrypto.sha256Hex(plaintext)),
                "数据库应按 SHA-256 哈希存储 Token");
        assertNull(persistence.userStore().findTokenByHash(plaintext),
                "数据库绝不明文存储 Token");
        assertTrue(tokenId > 0);
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("Token 撤销后鉴权失败")
    void revokedTokenFailsAuthentication() throws Exception {
        long adminId = userIdOf("admin");
        HttpResponse<String> created = send("POST", "/api/v1/admin/users/" + adminId + "/tokens",
                "{\"tokenName\":\"to-revoke\"}", adminToken);
        assertEquals(201, created.statusCode());
        Map<?, ?> body = json(created);
        String plaintext = String.valueOf(body.get("token"));
        long tokenId = ((Number) body.get("id")).longValue();

        assertEquals(200, get("/api/status", plaintext).statusCode(),
                "撤销前 Token 应可鉴权");
        HttpResponse<String> revoked = send("DELETE",
                "/api/v1/admin/users/" + adminId + "/tokens/" + tokenId, null, adminToken);
        assertEquals(200, revoked.statusCode());
        assertEquals(Boolean.TRUE, json(revoked).get("revoked"));
        assertEquals(401, get("/api/status", plaintext).statusCode(),
                "撤销后 Token 必须鉴权失败（401）");
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("Token 调用权限以所属用户角色为准")
    void tokenPermissionFollowsOwnerRole() throws Exception {
        long viewerId = createUser("viewer-token", "viewer123", "VIEWER");
        HttpResponse<String> created = send("POST", "/api/v1/admin/users/" + viewerId + "/tokens",
                "{\"tokenName\":\"viewer-ci\"}", adminToken);
        assertEquals(201, created.statusCode());
        String viewerToken = String.valueOf(json(created).get("token"));

        assertEquals(200, get("/api/status", viewerToken).statusCode(),
                "VIEWER 的 Token 可读");
        assertEquals(403, send("PUT", "/api/config", "{\"cache\":{\"maxEntries\":1}}",
                viewerToken).statusCode(), "VIEWER 的 Token 写接口必须 403（权限随所属用户角色）");
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("非 SUPER_ADMIN 访问用户管理接口返回 403")
    void nonSuperAdminCannotManageUsers() throws Exception {
        long adminRoleId = createUser("ops-admin", "ops12345", "ADMIN");
        assertTrue(adminRoleId > 0);
        String adminRoleToken = login("ops-admin", "ops12345");
        assertNotNull(adminRoleToken);

        assertEquals(403, get("/api/v1/admin/users", adminRoleToken).statusCode(),
                "ADMIN 角色不可访问用户管理接口");
        assertEquals(403, send("POST", "/api/v1/admin/users",
                "{\"username\":\"x1\",\"password\":\"secret1\",\"role\":\"VIEWER\"}",
                adminRoleToken).statusCode(), "ADMIN 角色不可新建用户");

        // SUPER_ADMIN 本人可访问
        assertEquals(200, get("/api/v1/admin/users", adminToken).statusCode(),
                "SUPER_ADMIN 可访问用户管理接口");
    }

    // ===================== 辅助 =====================

    private long createUser(String username, String password, String role) throws Exception {
        HttpResponse<String> response = send("POST", "/api/v1/admin/users",
                JsonSupport.write(Map.of("username", username, "password", password, "role", role)),
                adminToken);
        assertEquals(201, response.statusCode(), "创建用户应成功: " + response.body());
        return ((Number) json(response).get("id")).longValue();
    }

    private long userIdOf(String username) throws Exception {
        HttpResponse<String> users = get("/api/v1/admin/users", adminToken);
        assertEquals(200, users.statusCode());
        @SuppressWarnings("unchecked")
        List<Map<?, ?>> list = (List<Map<?, ?>>) json(users).get("users");
        for (Map<?, ?> user : list) {
            if (username.equals(user.get("username"))) {
                return ((Number) user.get("id")).longValue();
            }
        }
        throw new AssertionError("未找到用户: " + username);
    }

    private Map<?, ?> firstToken(Map<?, ?> listBody) {
        @SuppressWarnings("unchecked")
        List<Map<?, ?>> tokens = (List<Map<?, ?>>) listBody.get("tokens");
        assertFalse(tokens.isEmpty(), "Token 列表不应为空");
        return tokens.get(0);
    }

    private String login(String username, String password) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", username, "password", password)),
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            return null;
        }
        return String.valueOf(json(response).get("token"));
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String path, String jsonBody, String token)
            throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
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