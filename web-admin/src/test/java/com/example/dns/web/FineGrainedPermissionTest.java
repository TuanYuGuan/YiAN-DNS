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
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 细粒度资源权限（READ/WRITE 覆盖）端到端测试：
 * <ol>
 *   <li>VIEWER 即使自定义也无法获得写权限（保存被角色上限拒绝 + 接口 403）；</li>
 *   <li>ADMIN 可被授予某资源读写（LICENSE 默认 READ → 授予 WRITE 生效）；</li>
 *   <li>系统操作默认仅 SUPER_ADMIN（ADMIN effective=NONE 且 restart 403；SUPER 通过 RBAC）；</li>
 *   <li>权限变更写审计 PERMISSION_UPDATE；</li>
 *   <li>未配置用户回退角色默认（ADMIN ZONE=WRITE、LICENSE=READ）。</li>
 * </ol>
 */
class FineGrainedPermissionTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private HttpClient client;
    private String baseUrl;
    private String adminToken;

    @BeforeEach
    void setUp() throws Exception {
        Path configYaml = tempDir.resolve("config.yaml");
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
                .build();   // 未开启强制改密，专注资源面权限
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
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("VIEWER 即使自定义也无法获得写权限")
    void viewerCannotGainWriteEvenByOverride() throws Exception {
        long viewerId = createUser("viewer-x", "Viewer123456!", "VIEWER");
        // 保存层即拒绝（角色上限 cap=READ）
        HttpResponse<String> attempt = send("PUT",
                "/api/v1/admin/users/" + viewerId + "/permissions",
                "{\"permissions\":{\"zone\":\"WRITE\"}}", adminToken);
        assertEquals(400, attempt.statusCode(),
                "VIEWER 无法被授予写权限（保存被角色上限拒绝）");
        assertTrue(attempt.body().contains("INVALID_PERMISSION")
                        || attempt.body().contains("权限上限"),
                "应返回权限上限错误: " + attempt.body());

        // 运行时层也拒绝：VIEWER 访问 Zone 写接口 403
        String viewerToken = login("viewer-x", "Viewer123456!");
        assertNotNull(viewerToken);
        HttpResponse<String> write = send("POST", "/api/v1/zones",
                "{\"name\":\"t.example.com\"}", viewerToken);
        assertEquals(403, write.statusCode(), "VIEWER 写 Zone 必须 403");
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("ADMIN 可被授予某资源读写（LICENSE 默认只读 → 授予读写）")
    void adminCanBeGrantedResourceReadWrite() throws Exception {
        long adminId = createUser("ops-lic", "Ops12345678!", "ADMIN");
        Map<String, String> before = effective(getPermissions(adminId));
        assertEquals("READ", before.get("license"), "ADMIN 授权面默认只读");

        HttpResponse<String> grant = send("PUT",
                "/api/v1/admin/users/" + adminId + "/permissions",
                "{\"permissions\":{\"license\":\"WRITE\"}}", adminToken);
        assertEquals(200, grant.statusCode(), "ADMIN 可被授予 LICENSE 读写: " + grant.body());

        Map<String, String> after = effective(getPermissions(adminId));
        assertEquals("WRITE", after.get("license"), "授予后 ADMIN 授权面为读写");
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("系统操作默认仅 SUPER_ADMIN")
    void systemOpsDefaultOnlySuperAdmin() throws Exception {
        long adminId = createUser("ops-sys", "Ops12345678!", "ADMIN");
        Map<String, String> eff = effective(getPermissions(adminId));
        assertEquals("NONE", eff.get("systemOps"), "ADMIN 系统操作默认 NONE");

        String adminRoleToken = login("ops-sys", "Ops12345678!");
        HttpResponse<String> restart = send("POST", "/api/system/restart", "", adminRoleToken);
        assertEquals(403, restart.statusCode(), "ADMIN 默认无系统操作（403）");

        // 回归 fromKey 大小写缺陷：systemOps 是驼峰键，修复前授予一律 400「未知资源面」
        HttpResponse<String> grant = send("PUT",
                "/api/v1/admin/users/" + adminId + "/permissions",
                "{\"permissions\":{\"systemOps\":\"EXECUTE\"}}", adminToken);
        assertEquals(200, grant.statusCode(),
                "ADMIN 应可被授予 systemOps=EXECUTE（cap=EXECUTE）: " + grant.body());
        assertEquals("EXECUTE", effective(getPermissions(adminId)).get("systemOps"),
                "授予后 effective=EXECUTE");
        // 撤销（存 NONE 显式覆盖），ops-sys 会话继续可用
        assertEquals(200, send("PUT",
                "/api/v1/admin/users/" + adminId + "/permissions",
                "{\"permissions\":{\"systemOps\":\"NONE\"}}", adminToken).statusCode());

        // SUPER_ADMIN：effective=EXECUTE 且通过 RBAC 到达 handler（测试未注入 restartHandler → 503）
        long superId = userIdOf("admin");
        Map<String, String> superEff = effective(getPermissions(superId));
        assertEquals("EXECUTE", superEff.get("systemOps"), "SUPER_ADMIN 系统操作 EXECUTE");
        HttpResponse<String> superRestart = send("POST", "/api/system/restart", "", adminToken);
        assertTrue(superRestart.statusCode() == 503 || superRestart.statusCode() == 202,
                "SUPER_ADMIN 应通过 RBAC 到达 handler（非 403），实际 " + superRestart.statusCode());
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("权限变更写审计 PERMISSION_UPDATE（操作人/目标/资源面/变更前后）")
    void permissionChangeWritesAudit() throws Exception {
        long adminId = createUser("ops-audit", "Ops12345678!", "ADMIN");
        HttpResponse<String> resp = send("PUT",
                "/api/v1/admin/users/" + adminId + "/permissions",
                "{\"permissions\":{\"license\":\"WRITE\"}}", adminToken);
        assertEquals(200, resp.statusCode());

        AuditLogRecord audit = awaitAudit("PERMISSION_UPDATE");
        assertEquals("admin", audit.username(), "审计操作人应为 admin");
        assertEquals("ops-audit", audit.target(), "审计目标应为被配置的用户");
        assertTrue(audit.details().contains("license"),
                "审计详情应含资源面: " + audit.details());
        assertTrue(audit.details().contains("->") && audit.details().contains("WRITE"),
                "审计详情应含变更前后（默认 -> WRITE）: " + audit.details());
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("未配置用户回退角色默认（ADMIN ZONE=WRITE、LICENSE=READ）")
    void unconfiguredUserFallsBackToRoleDefault() throws Exception {
        long adminId = createUser("ops-fb", "Ops12345678!", "ADMIN");
        Map<String, String> eff = effective(getPermissions(adminId)); // 未配置任何覆盖
        assertEquals("WRITE", eff.get("zone"), "ADMIN Zone 默认读写（回退角色默认）");
        assertEquals("WRITE", eff.get("rules"), "ADMIN 规则默认读写");
        assertEquals("READ", eff.get("license"), "ADMIN 授权默认只读");
        assertEquals("NONE", eff.get("systemOps"), "ADMIN 系统操作默认无");
    }

    // ===================== 辅助 =====================

    private long createUser(String username, String password, String role) throws Exception {
        HttpResponse<String> response = send("POST", "/api/v1/admin/users",
                JsonSupport.write(Map.of("username", username, "password", password,
                        "role", role)), adminToken);
        assertEquals(201, response.statusCode(), "创建用户失败: " + response.body());
        return ((Number) json(response).get("id")).longValue();
    }

    private long userIdOf(String username) throws Exception {
        HttpResponse<String> users = get("/api/v1/admin/users", adminToken);
        @SuppressWarnings("unchecked")
        List<Map<?, ?>> list = (List<Map<?, ?>>) json(users).get("users");
        for (Map<?, ?> user : list) {
            if (username.equals(user.get("username"))) {
                return ((Number) user.get("id")).longValue();
            }
        }
        throw new AssertionError("未找到用户 " + username);
    }

    private Map<?, ?> getPermissions(long userId) throws Exception {
        HttpResponse<String> response = get("/api/v1/admin/users/" + userId + "/permissions",
                adminToken);
        assertEquals(200, response.statusCode(), "查询权限失败: " + response.body());
        return json(response);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> effective(Map<?, ?> permissionsBody) {
        return (Map<String, String>) permissionsBody.get("effective");
    }

    private AuditLogRecord awaitAudit(String action) throws Exception {
        long deadline = System.currentTimeMillis() + 10_000L;
        while (System.currentTimeMillis() < deadline) {
            for (AuditLogRecord record : persistence.auditLog().recent(300)) {
                if (action.equals(record.action())) {
                    return record;
                }
            }
            Thread.sleep(100);
        }
        throw new AssertionError("未等到审计 " + action);
    }

    private String login(String username, String password) throws Exception {
        HttpResponse<String> response = send("POST", "/api/auth/login",
                JsonSupport.write(Map.of("username", username, "password", password)), null);
        if (response.statusCode() != 200) {
            return null;
        }
        return String.valueOf(json(response).get("token"));
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token).GET().build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String path, String body, String token)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .method(method, HttpRequest.BodyPublishers.ofString(
                        body == null ? "" : body, StandardCharsets.UTF_8));
        builder.header("Content-Type", "application/json");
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