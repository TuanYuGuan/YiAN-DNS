/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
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
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 首次强制改密「实际成功但误报失败」修复回归（12-21 Bug 修复轮，W2 窗口）。
 *
 * <p>缺陷根因：{@code AuthController.changePassword} 在口令已经 config.yaml/sys_users
 * 权威落库之后、200 响应写出之前执行辅助失效段（其他会话失效 + 全量 Token 撤销），
 * 该段 SQL 异常（典型触发：重启后首改与 P1-16 启动期恢复演练写库并发 → WAL busy）
 * 裸奔至 HttpRouter 通用 500 —— 前端如实报「修改失败」，而新密码实际可用。</p>
 *
 * <p>修复断言（关闭态与开启态同码路径，两态各测）：</p>
 * <ol>
 *   <li>故障注入（外连 DROP sys_tokens）下改密 → 200 + {@code changed:true} +
 *       {@code sessionInvalidationIncomplete:true}，新密码真实生效（旧 401/新 200）；</li>
 *   <li>{@code PASSWORD_CHANGE_AUX_FAILED} 审计落库且不含异常细节（脱敏口径）；</li>
 *   <li>正常路径行为不回归：无 {@code sessionInvalidationIncomplete} 字段、
 *       {@code revokedTokens} 计数正确（既有成功路径响应结构只增可选字段）。</li>
 * </ol>
 */
class PasswordChangeRevokeFailureTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private HttpClient client;
    private String baseUrl;
    /** 开启态模拟反代：请求带 X-Forwarded-Proto: https（ComplianceWebTlsTest 同口径）。 */
    private boolean viaProxy;

    private static final String NEW_PW = "NewP@ssw0rd-W2x";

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
                .restartHandler(() -> {})
                .shutdownHandler(() -> {})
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
    @DisplayName("W2 关闭态·首次强制改密：辅助撤销段故障不得把已生效改密翻转为 500")
    void revokeFailureStillReportsChangedWhenComplianceOff() throws Exception {
        // 用户报告形态：初始强制改密（pcr 会话）期间命中窗口——全程仅白名单端点
        Map<?, ?> login = json(post("/api/auth/login", loginBody("admin", "admin"), null));
        String token = String.valueOf(login.get("token"));
        assertEquals(Boolean.TRUE, login.get("passwordChangeRequired"));

        // DROP sys_tokens：revokeAllByUser 的 PreparedStatement 编译即抛 SQLException，
        // 无论有无 Token 行——必现 W2 异常路径（等价重启后与恢复演练写库冲突的表不可用态）
        dropTable("sys_tokens");

        HttpResponse<String> resp = post("/api/v1/admin/users/change-password",
                changeBody("admin", NEW_PW), token);
        assertEquals(200, resp.statusCode(),
                "改密辅助段失败必须仍按成功响应（口令已权威落库，修复前为 500 误报）: " + resp.body());
        Map<?, ?> body = json(resp);
        assertEquals(Boolean.TRUE, body.get("changed"), "changed 必须为 true");
        assertEquals(Boolean.TRUE, body.get("sessionInvalidationIncomplete"),
                "辅助段失败必须携带非敏感降级标记: " + body);

        // 改密真实生效：旧密码 401、新密码 200（用户视角不存在任何「失败」）
        assertEquals(401, post("/api/auth/login", loginBody("admin", "admin"), null).statusCode());
        assertEquals(200, post("/api/auth/login", loginBody("admin", NEW_PW), null).statusCode());

        // 审计留痕且脱敏：事件码在、异常细节（表名/SQL 异常类名）不在
        AuditLogRecord aux = awaitAudit("PASSWORD_CHANGE_AUX_FAILED", 10_000L);
        assertNotNull(aux, "改密辅助段失败必须留 PASSWORD_CHANGE_AUX_FAILED 审计");
        String flat = aux.details() + aux.target();
        assertFalse(flat.contains("sys_tokens") || flat.contains("SQLException"),
                "审计 details 不得携带异常细节（脱敏红线）: " + flat);
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("W2 开启态：level2 开启（反代模式）后辅助段同码路径，修复行为等价")
    void revokeFailureStillReportsChangedWhenComplianceOn() throws Exception {
        Map<?, ?> login = json(post("/api/auth/login", loginBody("admin", "admin"), null));
        String token = String.valueOf(login.get("token"));
        // 先完成首次改密解除 pcr（业务端点随即可用），再开合规、注入故障、二次改密
        assertEquals(200, post("/api/v1/admin/users/change-password",
                changeBody("admin", NEW_PW), token).statusCode(), "首次改密应成功");
        String token2 = String.valueOf(json(post("/api/auth/login",
                loginBody("admin", NEW_PW), null)).get("token"));

        // 开启合规（与 ComplianceLevel2EndpointTest 同口径：反代模式过 B2 闸门）
        assertEquals(200, put("/api/config",
                "{\"compliance\":{\"level2Enabled\":true},"
                        + "\"web\":{\"tls\":{\"terminatedByProxy\":true}}}", token2).statusCode(),
                "合规开启必须成功");
        viaProxy = true; // 开启后所有请求经反代标记（ComplianceWebTlsTest 同口径）
        // H6 既有语义：开启合规时无口令时间基准的旧会话按过期处理被移除——重登取新会话
        String token3 = String.valueOf(json(post("/api/auth/login",
                loginBody("admin", NEW_PW), null)).get("token"));
        dropTable("sys_tokens");

        String pw2 = "SecondP@ss-91x";
        HttpResponse<String> resp = post("/api/v1/admin/users/change-password",
                changeBody(NEW_PW, pw2), token3);
        assertEquals(200, resp.statusCode(), "开启态修复等价生效: " + resp.body());
        Map<?, ?> body = json(resp);
        assertEquals(Boolean.TRUE, body.get("changed"));
        assertEquals(Boolean.TRUE, body.get("sessionInvalidationIncomplete"));
        assertEquals(200, post("/api/auth/login", loginBody("admin", pw2), null).statusCode());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("正常路径不回归：无降级标记，Token 撤销计数正确，响应结构只增可选字段")
    void happyPathUnchanged() throws Exception {
        Map<?, ?> login = json(post("/api/auth/login", loginBody("admin", "admin"), null));
        String token = String.valueOf(login.get("token"));
        // 先完成首次强制改密解除 pcr，再签发真实 Token（撤销计数可见）
        assertEquals(200, post("/api/v1/admin/users/change-password",
                changeBody("admin", NEW_PW), token).statusCode(), "首次改密应成功");
        String token2 = String.valueOf(json(post("/api/auth/login",
                loginBody("admin", NEW_PW), null)).get("token"));
        issueOneToken(token2);

        String pw2 = "ThirdP@ss-77k";
        HttpResponse<String> resp = post("/api/v1/admin/users/change-password",
                changeBody(NEW_PW, pw2), token2);
        assertEquals(200, resp.statusCode(), resp.body());
        Map<?, ?> body = json(resp);
        assertEquals(Boolean.TRUE, body.get("changed"));
        assertFalse(body.containsKey("sessionInvalidationIncomplete"),
                "正常路径不得出现降级字段: " + body);
        assertEquals(1, ((Number) body.get("revokedTokens")).intValue(),
                "已签发的 1 条 Token 应被撤销: " + body);
        assertNotNull(body.get("invalidatedSessions"));

        // 当前会话保持、旧密码失效
        assertEquals(200, get("/api/auth/me", token2).statusCode());
        assertEquals(401, post("/api/auth/login", loginBody("admin", NEW_PW), null).statusCode());
    }

    // ===================== 辅助 =====================

    /** 签发一条 API Token 并返回 admin 的 sys_users id（保证 revoke 段 SQL 真实执行）。 */
    private long issueOneToken(String token) throws Exception {
        long id = adminUserId(token);
        HttpResponse<String> created = post("/api/v1/admin/users/" + id + "/tokens",
                "{\"tokenName\":\"w2-audit-probe\"}", token);
        // 既有契约（UserTokenRbacEndpointTest 同口径）：Token 创建成功返回 201，明文仅此一次
        assertEquals(201, created.statusCode(), "Token 签发应成功: " + created.body());
        return id;
    }

    private long adminUserId(String token) throws Exception {
        Map<?, ?> users = json(get("/api/v1/admin/users", token));
        List<?> list = (List<?>) users.get("users");
        for (Object item : list) {
            Map<?, ?> u = (Map<?, ?>) item;
            if ("admin".equals(u.get("username"))) {
                return ((Number) u.get("id")).longValue();
            }
        }
        throw new AssertionError("sys_users 中应存在 admin: " + users);
    }

    /** 外连对主库执行 DDL（WAL 并发 busy_timeout 重试 5s）——制造 Token 撤销表缺失。 */
    private void dropTable(String table) throws Exception {
        long deadline = System.currentTimeMillis() + 5_000L;
        SQLException last = null;
        while (System.currentTimeMillis() < deadline) {
            try (Connection conn = DriverManager.getConnection(
                    "jdbc:sqlite:" + tempDir.resolve("yiandns.db").toAbsolutePath());
                 Statement st = conn.createStatement()) {
                st.execute("DROP TABLE IF EXISTS " + table);
                return;
            } catch (SQLException e) {
                last = e;
                Thread.sleep(100);
            }
        }
        throw new AssertionError("DROP " + table + " 失败", last);
    }

    private AuditLogRecord awaitAudit(String action, long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            for (AuditLogRecord r : persistence.auditLog().recent(200)) {
                if (action.equals(r.action())) {
                    return r;
                }
            }
            Thread.sleep(100);
        }
        return null;
    }

    private static String loginBody(String user, String pw) {
        return "{\"username\":\"" + user + "\",\"password\":\"" + pw + "\"}";
    }

    /** 改密请求体：confirm 一致 + invalidateOtherSessions=true（前端首次改密同参形态）。 */
    private static String changeBody(String oldPw, String newPw) {
        return "{\"oldPassword\":\"" + oldPw + "\",\"newPassword\":\"" + newPw + "\","
                + "\"confirmNewPassword\":\"" + newPw + "\","
                + "\"invalidateOtherSessions\":true}";
    }

    private void applyProxyHeader(HttpRequest.Builder builder) {
        if (viaProxy) {
            builder.header("X-Forwarded-Proto", "https");
        }
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .GET();
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        applyProxyHeader(builder);
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, String jsonBody, String token)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        applyProxyHeader(builder);
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> put(String path, String jsonBody, String token)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        applyProxyHeader(builder);
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static Map<?, ?> json(HttpResponse<String> response) throws Exception {
        return JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)),
                Map.class);
    }
}