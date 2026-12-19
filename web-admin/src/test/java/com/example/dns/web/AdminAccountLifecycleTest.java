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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-6 / P1-1：内置 admin 改名/停用（仅 {@code level2Enabled=true} 生效）：
 * <ol>
 *   <li>创建新超管（复用既有用户模型）后停用内置 admin：登录拒绝、既有会话立即
 *       失效、API Token 经 active 复验拒绝；</li>
 *   <li>防锁死 fail-closed：无其他 ACTIVE 超管（含「其他超管已 DISABLED」的
 *       active 过滤口径）时停用被拒，系统保持可登录；</li>
 *   <li>重命名保留 user id 与全部关联（权限/Token/审计归属不断裂），config 权威
 *       跟随，旧名登录拒绝、新名登录成功；</li>
 *   <li>操作审计 USER_UPDATE（details 含 builtinAdmin/renamed/invalidatedSessions）；</li>
 *   <li>RBAC：ADMIN 角色操作 → 403 且经 H8 补齐的拦截器留痕记 FORBIDDEN_ACCESS；</li>
 *   <li>合规关闭完全回归历史：DISABLED 写库但登录不拦截（历史怪状逐字节保留）、
 *       改名请求明确 400 拒绝。</li>
 * </ol>
 */
class AdminAccountLifecycleTest {

    private static final String NEW_SUPER = "root2";
    private static final String NEW_SUPER_PW = "N3w!SuperPwd2026";

    @TempDir
    Path tempDir;

    private SqlitePersistenceService persistence;
    private WebAdminServer server;
    private HttpClient client;
    private String baseUrl;

    @BeforeEach
    void setUp() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("p16.db"))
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

    // ===================== HTTP 辅助 =====================

    /** 登录并返回 token；expectStatus 用于负例断言（如停用后 401）。 */
    private int loginStatus(String user, String password) throws Exception {
        HttpResponse<String> response = send("POST", "/api/auth/login",
                JsonSupport.write(Map.of("username", user, "password", password)), null);
        return response.statusCode();
    }

    private String login(String user, String password) throws Exception {
        HttpResponse<String> response = send("POST", "/api/auth/login",
                JsonSupport.write(Map.of("username", user, "password", password)), null);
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

    private HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("X-Forwarded-Proto", "https");
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return client.send(builder.GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    /** 列表端点解析某用户 id。 */
    private long userId(String token, String username) throws Exception {
        HttpResponse<String> resp = get("/api/v1/admin/users", token);
        assertEquals(200, resp.statusCode(), resp.body());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(resp.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        for (Object item : (List<?>) body.get("users")) {
            Map<?, ?> user = (Map<?, ?>) item;
            if (username.equals(user.get("username"))) {
                return ((Number) user.get("id")).longValue();
            }
        }
        throw new AssertionError("用户不存在: " + username);
    }

    /** 创建一个新超级管理员（复用既有用户模型），返回其 id。 */
    private long createSuperAdmin(String token) throws Exception {
        HttpResponse<String> resp = send("POST", "/api/v1/admin/users",
                JsonSupport.write(Map.of("username", NEW_SUPER, "password", NEW_SUPER_PW,
                        "role", "SUPER_ADMIN", "mustChangePassword", false)), token);
        assertEquals(201, resp.statusCode(), "创建新超管必须成功: " + resp.body());
        return userId(token, NEW_SUPER);
    }

    private AuditLogRecord awaitAudit(String action, String detailsFragment) throws Exception {
        long deadline = System.currentTimeMillis() + 5_000L;
        while (System.currentTimeMillis() < deadline) {
            for (AuditLogRecord row : persistence.auditLog().recent(300)) {
                if (action.equals(row.action())
                        && (detailsFragment == null || row.details().contains(detailsFragment))) {
                    return row;
                }
            }
            Thread.sleep(100L);
        }
        throw new AssertionError("5 秒内未找到 action=" + action
                + " details含=" + detailsFragment);
    }

    // ===================== 停用 =====================

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：建新超管后停用内置 admin——登录拒绝+审计留痕，新超管可用")
    void disableBuiltinAdminAfterCreateNewSuperAdmin() throws Exception {
        String admin = login("admin", "admin");
        createSuperAdmin(admin);
        long adminId = userId(admin, "admin");

        HttpResponse<String> disable = send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"status\":\"DISABLED\"}", admin);
        assertEquals(200, disable.statusCode(), "有其他 ACTIVE 超管时停用必须成功: "
                + disable.body());

        assertEquals(401, loginStatus("admin", "admin"),
                "停用后内置 admin 登录必须被拒绝（config 凭据分支 active 拦截）");
        assertEquals(200, loginStatus(NEW_SUPER, NEW_SUPER_PW),
                "新超管必须可正常登录（系统未锁死）");

        AuditLogRecord audit = awaitAudit("USER_UPDATE", "builtinAdmin=true");
        assertEquals("admin", audit.username(), "审计操作者必须是执行停用的会话用户");
        assertTrue(audit.details().contains("status=DISABLED"), audit.details());
        assertTrue(audit.details().contains("invalidatedSessions="),
                "审计必须记录被下线会话数: " + audit.details());
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：停用后既有 admin 会话立即失效（不等自然过期）")
    void existingAdminSessionInvalidatedAfterDisable() throws Exception {
        String admin = login("admin", "admin");
        assertEquals(200, get("/api/auth/me", admin).statusCode(), "前置：会话有效");
        createSuperAdmin(admin);
        long adminId = userId(admin, "admin");

        // 用新超管会话执行停用（更贴近真实迁移路径：新超管接管后停用旧 admin）
        String root = login(NEW_SUPER, NEW_SUPER_PW);
        assertEquals(200, send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"status\":\"DISABLED\"}", root).statusCode());

        assertEquals(401, get("/api/auth/me", admin).statusCode(),
                "停用后既有 admin 会话必须立即失效（invalidateSessions）");
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：停用后 admin 的 API Token 经 active 复验拒绝")
    void adminApiTokenRejectedAfterDisable() throws Exception {
        String admin = login("admin", "admin");
        long adminId = userId(admin, "admin");
        HttpResponse<String> issued = send("POST",
                "/api/v1/admin/users/" + adminId + "/tokens",
                "{\"tokenName\":\"lifecycle-token\"}", admin);
        assertEquals(201, issued.statusCode(), issued.body());
        String rawToken = String.valueOf(JsonSupport.read(
                new ByteArrayInputStream(issued.body().getBytes(StandardCharsets.UTF_8)),
                Map.class).get("token"));
        assertEquals(200, get("/api/status", rawToken).statusCode(),
                "前置：Token 停用前可用");

        createSuperAdmin(admin);
        assertEquals(200, send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"status\":\"DISABLED\"}", admin).statusCode());

        assertEquals(401, get("/api/status", rawToken).statusCode(),
                "停用后 Token 必须被 verify(rawToken) 的 active 复验拒绝");
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：无其他 ACTIVE 超管时停用被拒（防锁死 fail-closed）")
    void disableRejectedWhenNoOtherActiveSuperAdmin() throws Exception {
        String admin = login("admin", "admin");
        long adminId = userId(admin, "admin");

        HttpResponse<String> resp = send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"status\":\"DISABLED\"}", admin);
        assertEquals(400, resp.statusCode(), "唯一超管停用必须被拒: " + resp.body());
        assertTrue(resp.body().contains("防止锁死"), resp.body());

        assertEquals(200, loginStatus("admin", "admin"),
                "被拒后 admin 必须仍可登录（系统未进入无超管状态）");
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：其他超管已 DISABLED 时仍拒绝停用（active 过滤口径）")
    void disableRejectedWhenOtherSuperAdminIsDisabled() throws Exception {
        String admin = login("admin", "admin");
        long rootId = createSuperAdmin(admin);
        long adminId = userId(admin, "admin");
        // 先把另一个超管停用（非 config admin，走普通路径）
        assertEquals(200, send("PUT", "/api/v1/admin/users/" + rootId,
                "{\"status\":\"DISABLED\"}", admin).statusCode());

        HttpResponse<String> resp = send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"status\":\"DISABLED\"}", admin);
        assertEquals(400, resp.statusCode(),
                "DISABLED 超管不计入可用数——停用必须仍被拒（countSuperAdmins 旧口径会误放）: "
                        + resp.body());
        assertTrue(resp.body().contains("防止锁死"));
        assertEquals(200, loginStatus("admin", "admin"), "admin 必须仍可登录");
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：停用后重新启用 admin，登录恢复")
    void reEnableBuiltinAdminRestoresLogin() throws Exception {
        String admin = login("admin", "admin");
        createSuperAdmin(admin);
        long adminId = userId(admin, "admin");
        assertEquals(200, send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"status\":\"DISABLED\"}", admin).statusCode());
        assertEquals(401, loginStatus("admin", "admin"));

        String root = login(NEW_SUPER, NEW_SUPER_PW);
        assertEquals(200, send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"status\":\"ACTIVE\"}", root).statusCode(), "重新启用必须成功");
        assertEquals(200, loginStatus("admin", "admin"),
                "启用后 admin 登录必须恢复（status=ACTIVE 同端点反向）");
    }

    // ===================== 重命名 =====================

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：重命名 admin 保留 id 与关联——旧名拒绝、新名登录、权限跟随")
    void renameBuiltinAdminKeepsIdAndAssociations() throws Exception {
        String admin = login("admin", "admin");
        long adminId = userId(admin, "admin");

        HttpResponse<String> rename = send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"username\":\"root-admin\"}", admin);
        assertEquals(200, rename.statusCode(), "重命名必须成功: " + rename.body());

        assertEquals(401, loginStatus("admin", "admin"),
                "旧名必须不可登录（config 权威与 sys_users 行均已改名）");
        assertEquals(200, loginStatus("root-admin", "admin"),
                "新名 + 原口令必须可登录（config 凭据权威跟随 adminUsername）");

        String renamed = login("root-admin", "admin");
        // id 与关联不断裂：权限面按 userId 跟随（SUPER_ADMIN 审计面默认 READ）
        HttpResponse<String> perms = get("/api/v1/admin/users/" + adminId + "/permissions",
                renamed);
        assertEquals(200, perms.statusCode(), perms.body());
        assertTrue(perms.body().contains("audit"), "权限关联必须按 id 跟随: " + perms.body());

        AuditLogRecord audit = awaitAudit("USER_UPDATE", "renamed=admin->root-admin");
        assertEquals("admin", audit.target(), "审计 target 保留改名前用户名（归属链起点）");
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：重命名冲突名/非法字符被拒，admin 不受影响")
    void renameRejectsDuplicateOrInvalidName() throws Exception {
        String admin = login("admin", "admin");
        long adminId = userId(admin, "admin");
        createSuperAdmin(admin);

        HttpResponse<String> dup = send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"username\":\"" + NEW_SUPER + "\"}", admin);
        assertEquals(400, dup.statusCode(), "重名必须被拒: " + dup.body());
        assertTrue(dup.body().contains("已存在"), dup.body());

        HttpResponse<String> invalid = send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"username\":\"bad name!\"}", admin);
        assertEquals(400, invalid.statusCode(), "非法字符必须被拒: " + invalid.body());

        assertEquals(200, loginStatus("admin", "admin"), "被拒后 admin 必须未受影响");
    }

    // ===================== RBAC =====================

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：ADMIN 角色操作生命周期端点 403 且记 FORBIDDEN_ACCESS")
    void adminRoleForbiddenFromLifecycle() throws Exception {
        String super0 = login("admin", "admin");
        long adminId = userId(super0, "admin");
        HttpResponse<String> created = send("POST", "/api/v1/admin/users",
                JsonSupport.write(Map.of("username", "ops-admin", "password", "Ops!Passw0rd2026",
                        "role", "ADMIN", "mustChangePassword", false)), super0);
        assertEquals(201, created.statusCode(), created.body());

        String ops = login("ops-admin", "Ops!Passw0rd2026");
        HttpResponse<String> resp = send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"status\":\"DISABLED\"}", ops);
        assertEquals(403, resp.statusCode(),
                "ADMIN 不得操作内置管理员生命周期（SUPER_ADMIN 专属路由）: " + resp.body());

        AuditLogRecord audit = awaitAudit("FORBIDDEN_ACCESS", "/api/v1/admin/users");
        assertEquals("ops-admin", audit.username(), "越权探测必须反解操作者（H8 拦截器留痕）");
    }

    // ===================== 合规关闭回归 =====================

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("合规关：DISABLED 可写库但登录不拦截（历史怪状保留）、改名请求明确 400")
    void level2OffKeepsHistoricalBehavior() throws Exception {
        server.stop();
        server = startServer(loadConfig(false));
        baseUrl = "http://127.0.0.1:" + server.port();

        String admin = login("admin", "admin");
        long adminId = userId(admin, "admin");

        // 历史行为：updateUser 对 admin 行无 RESERVED 保护，可写 DISABLED
        HttpResponse<String> disable = send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"status\":\"DISABLED\"}", admin);
        assertEquals(200, disable.statusCode(),
                "合规关闭时停用写库保持历史行为: " + disable.body());
        // 历史怪状逐字节保留：config 凭据分支不查 active——DISABLED 仍可登录
        assertEquals(200, loginStatus("admin", "admin"),
                "合规关闭时停用不得改变登录行为（历史：config 权威不查 active）");
        // 写库确实生效（列表可见 DISABLED）
        HttpResponse<String> users = get("/api/v1/admin/users", admin);
        assertTrue(users.body().contains("DISABLED"), "状态写库必须生效: " + users.body());

        // 改名是 P1-6 新能力：合规关闭明确拒绝（不静默忽略）
        HttpResponse<String> rename = send("PUT", "/api/v1/admin/users/" + adminId,
                "{\"username\":\"root-admin\"}", admin);
        assertEquals(400, rename.statusCode(),
                "合规关闭时改名必须明确 400 拒绝: " + rename.body());
        assertTrue(rename.body().contains("合规未开启"), rename.body());
        assertEquals(200, loginStatus("admin", "admin"), "拒绝后 admin 不受影响");
        assertNotEquals(401, loginStatus("admin", "admin"));
    }
}