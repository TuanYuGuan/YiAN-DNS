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
import com.example.dns.web.auth.PasswordHasher;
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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-5 / H8：审计读取权限收敛 AUDIT 专用资源面（仅 {@code level2Enabled=true} 生效）：
 * <ol>
 *   <li>合规开：SUPER_ADMIN 角色默认 READ（三审计读取端点放行）；</li>
 *   <li>合规开：VIEWER default=NONE 且 cap=NONE——审计分页/链校验/对账全部 403，
 *       且超管无法为 VIEWER 授予（saveOverrides cap 校验 400）；越权被 afterHandler
 *       既有链记 FORBIDDEN_ACCESS（任务要求4：记入审计，与 H7 口径一致）；</li>
 *   <li>合规开：ADMIN default=NONE → 超管显式授予 READ 后放行（授予路径闭环）；</li>
 *   <li>合规开：业务日志（error/runtime/slow/ai_dga）不在收敛面，VIEWER 照常读；
 *       审计写入埋点（LOGIN_FAILED 等）不受影响；</li>
 *   <li>合规关：AUDIT 面按普通面规则回退——VIEWER 历史可读（红线2逐字节回归）。</li>
 * </ol>
 * 全部判定走既有 PermissionService/HttpRouter.res 拦截器，无平行白名单。
 */
class AuditReadPermissionTest {

    private static final String VIEWER_USER = "viewer-user";
    private static final String VIEWER_PW = "View3r!Passw0rd";
    private static final String ADMIN_USER = "admin-user";
    private static final String ADMIN_PW = "Adm1n!Passw0rd";

    @TempDir
    Path tempDir;

    private SqlitePersistenceService persistence;
    private WebAdminServer server;
    private HttpClient client;
    private String baseUrl;
    private long viewerId;
    private long adminId;

    @BeforeEach
    void setUp() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("h8.db"))
                .cleanupOnStartup(false)
                .open();
        // 直接经存储层建用户（合规复杂度口令，不触发强制改密），返回自增 id 供授权用
        viewerId = persistence.userStore().insertUser(VIEWER_USER,
                PasswordHasher.hash(VIEWER_PW), "VIEWER", false);
        adminId = persistence.userStore().insertUser(ADMIN_USER,
                PasswordHasher.hash(ADMIN_PW), "ADMIN", false);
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

    /** 轮询等待审计落库（VIP 队列异步刷盘，上限 5 秒）。 */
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

    // ===================== 合规开：收敛与授予 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：SUPER_ADMIN 角色默认 READ，审计读取三端点放行")
    void superAdminCanReadAuditWhenLevel2On() throws Exception {
        String token = login("admin", "admin");
        assertEquals(200, get("/api/v1/logs/audit", token).statusCode(),
                "SUPER_ADMIN 必须可读审计分页（角色默认 READ）");
        assertEquals(200, get("/api/v1/logs/audit/verify", token).statusCode(),
                "SUPER_ADMIN 必须可读链校验（迁移 AUDIT 面后默认 READ）");
        assertEquals(200, get("/api/v1/logs/audit/reconcile", token).statusCode(),
                "SUPER_ADMIN 必须可读对账（迁移 AUDIT 面后默认 READ）");
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：VIEWER 审计分页 403，越权经 afterHandler 记 FORBIDDEN_ACCESS")
    void viewerForbiddenOnAuditReadWhenLevel2On() throws Exception {
        String token = login(VIEWER_USER, VIEWER_PW);
        HttpResponse<String> resp = get("/api/v1/logs/audit", token);
        assertEquals(403, resp.statusCode(),
                "VIEWER 必须失去审计读取（H8 default=NONE）: " + resp.body());
        assertTrue(resp.body().contains("FORBIDDEN"), "错误码必须为既有 RBAC FORBIDDEN");
        assertTrue(resp.body().contains("审计日志"),
                "403 描述必须点名 AUDIT 面（与既有 res 拦截口径一致）: " + resp.body());
        assertFalse(resp.body().contains("audit_logs"),
                "403 响应不得泄漏任何审计数据");

        // 任务要求4：无权限访问记入审计（既有 afterHandler → FORBIDDEN_ACCESS，零新增链路）
        AuditLogRecord audit = awaitAudit("FORBIDDEN_ACCESS");
        assertEquals(VIEWER_USER, audit.username(), "越权探测必须反解 Bearer 操作者");
        assertTrue(audit.details().contains("/api/v1/logs/audit"),
                "必须记录被拒 URI: " + audit.details());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：VIEWER 链校验/对账同样 403（MAINTENANCE→AUDIT 迁移生效）")
    void viewerForbiddenOnVerifyReconcileWhenLevel2On() throws Exception {
        String token = login(VIEWER_USER, VIEWER_PW);
        assertEquals(403, get("/api/v1/logs/audit/verify", token).statusCode(),
                "VIEWER 不得读取审计链校验");
        assertEquals(403, get("/api/v1/logs/audit/reconcile", token).statusCode(),
                "VIEWER 不得读取审计对账");
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：超管无法为 VIEWER 授予审计读（cap=NONE，fail-closed）")
    void viewerCannotBeGrantedAuditReadWhenLevel2On() throws Exception {
        String admin = login("admin", "admin");
        HttpResponse<String> resp = send("PUT",
                "/api/v1/admin/users/" + viewerId + "/permissions",
                "{\"permissions\":{\"audit\":\"READ\"}}", admin);
        assertEquals(400, resp.statusCode(),
                "VIEWER cap=NONE，授予必须被 saveOverrides 拒绝: " + resp.body());
        assertTrue(resp.body().contains("INVALID_PERMISSION"));
        assertTrue(resp.body().contains("审计日志") && resp.body().contains("上限"),
                "拒绝消息必须说明面上限: " + resp.body());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：ADMIN 默认 403，超管显式授予 READ 后放行（授予路径闭环）")
    void adminDefaultDeniedThenGrantedWhenLevel2On() throws Exception {
        String token = login(ADMIN_USER, ADMIN_PW);
        assertEquals(403, get("/api/v1/logs/audit", token).statusCode(),
                "ADMIN default=NONE，默认不得读审计");

        String admin = login("admin", "admin");
        HttpResponse<String> grant = send("PUT",
                "/api/v1/admin/users/" + adminId + "/permissions",
                "{\"permissions\":{\"audit\":\"READ\"}}", admin);
        assertEquals(200, grant.statusCode(), "ADMIN cap=READ，显式授予必须成功: " + grant.body());

        assertEquals(200, get("/api/v1/logs/audit", token).statusCode(),
                "授予后 ADMIN 必须可读（覆盖立即生效，缓存已失效）");
        // 授权动作本身留痕（既有 PERMISSION_UPDATE 审计链）
        AuditLogRecord audit = awaitAudit("PERMISSION_UPDATE");
        assertEquals(ADMIN_USER, audit.target(), "授权审计目标必须是被授权用户");
        assertTrue(audit.details().contains("audit"),
                "授权审计必须含资源面键: " + audit.details());
    }

    // ===================== 合规开：不收敛面与写入埋点 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：业务日志不在收敛面，VIEWER 照常读取")
    void viewerCanReadOtherLogTypesWhenLevel2On() throws Exception {
        String token = login(VIEWER_USER, VIEWER_PW);
        assertEquals(200, get("/api/v1/logs/error", token).statusCode(),
                "error 日志非审计数据，VIEWER 历史可读不受收敛影响");
        assertEquals(200, get("/api/v1/logs/slow", token).statusCode(),
                "slow 日志同上");
        assertEquals(200, get("/api/v1/logs/runtime", token).statusCode(),
                "runtime 日志同上");
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：审计写入埋点不受收敛影响（VIEWER 登录失败照常落库）")
    void auditWritePathUnaffectedWhenLevel2On() throws Exception {
        HttpResponse<String> resp = send("POST", "/api/auth/login",
                JsonSupport.write(Map.of("username", VIEWER_USER, "password", "wrong-pw")),
                null);
        assertEquals(401, resp.statusCode(), "错密码必须 401: " + resp.body());

        AuditLogRecord audit = awaitAudit("LOGIN_FAILED");
        assertEquals(VIEWER_USER, audit.username(), "登录失败审计照常写入（收敛只动读取面）");
    }

    // ===================== 合规关：历史回归 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规关：VIEWER 历史可读审计（AUDIT 面按普通面规则回退）")
    void viewerCanReadAuditWhenLevel2Off() throws Exception {
        server.stop();
        server = startServer(loadConfig(false));
        baseUrl = "http://127.0.0.1:" + server.port();

        String token = login(VIEWER_USER, VIEWER_PW);
        assertEquals(200, get("/api/v1/logs/audit", token).statusCode(),
                "合规关闭时 VIEWER 必须保持历史审计读取（红线2）");
        assertEquals(200, get("/api/v1/logs/audit/verify", token).statusCode(),
                "合规关闭时链校验保持历史 VIEWER 可读");
        assertEquals(200, get("/api/v1/logs/audit/reconcile", token).statusCode(),
                "合规关闭时对账保持历史 VIEWER 可读");
        // 合规关时授予 VIEWER audit 面不再被 cap 拒绝（普通面 cap=READ，历史语义）
        String admin = login("admin", "admin");
        assertEquals(200, send("PUT", "/api/v1/admin/users/" + viewerId + "/permissions",
                        "{\"permissions\":{\"audit\":\"READ\"}}", admin).statusCode(),
                "合规关闭时 AUDIT 按普通面规则（VIEWER cap=READ），不得残留 H8 收敛");
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("全局约束：合规关时拦截器 403（minRole+资源面两分支）静默不留痕")
    void level2OffInterceptorForbiddenNotAudited() throws Exception {
        server.stop();
        server = startServer(loadConfig(false));
        baseUrl = "http://127.0.0.1:" + server.port();
        String viewer = login(VIEWER_USER, VIEWER_PW);

        // 分支一：minRole 403——VIEWER 访问 SUPER_ADMIN 专属路由（拦截器在 handler 前拒绝）
        HttpResponse<String> clear = send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true}", viewer);
        assertEquals(403, clear.statusCode(), "关闭态 minRole 拒绝行为本身与历史一致");

        // 分支二：res 资源面 403——VIEWER effective=READ < WRITE（PUT settings 挂 CONFIG 面）
        HttpResponse<String> settings = send("PUT", "/api/v1/logs/settings",
                "{\"logRetentionDays\":30}", viewer);
        assertEquals(403, settings.statusCode(), "关闭态资源面拒绝行为本身与历史一致");

        // P1 全局约束：H8 新增的拦截器就地留痕必须受 level2 门控——关闭态静默不落库
        //（回归历史「拦截器 403 无痕」；P0 afterHandler 对 handler 内业务 403 的留痕不在此列）
        persistence.auditLog().flushNow();
        for (com.example.dns.storage.AuditLogRecord row : persistence.auditLog().recent(300)) {
            assertFalse("FORBIDDEN_ACCESS".equals(row.action()),
                    "合规关闭时拦截器 403 不得新增留痕（全局约束）: " + row.details());
        }
    }
}