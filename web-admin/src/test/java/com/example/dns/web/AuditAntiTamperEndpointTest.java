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
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P0-5 审计防删改端点验收：
 * <ul>
 *   <li>合规开启后 clear-query-log 不清 audit_logs；</li>
 *   <li>独立高危清空端点要求二次确认与双人审批，清空事件自身保留；</li>
 *   <li>链校验端点可发现篡改；</li>
 *   <li>合规关闭时高危端点拒绝，历史 clear-query-log 行为恢复。</li>
 * </ul>
 */
class AuditAntiTamperEndpointTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private DnsConfigManager configManager;
    private HttpClient client;
    private String baseUrl;
    private String adminToken;

    @BeforeEach
    void setUp() throws Exception {
        configManager = DnsConfigManager.fromFiles(tempDir.resolve("config.yaml"));
        configManager.load();
        // B2 后合规必须在启动时建立安全态监听（明文监听上运行时开合规已被闸门A拒绝）：
        // 启动即开合规 + 反代模式，与生产装配形态一致
        configManager.updateOverlay(Map.of(
                "compliance", Map.of("level2Enabled", true),
                "web", Map.of("tls", Map.of("terminatedByProxy", true))));
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .complianceEnabledSupplier(
                        () -> configManager.current().compliance().level2Enabled())
                .auditTrailFile(tempDir.resolve("audit_trail.log"))
                .open();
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
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开启：clear-query-log 保留审计；高危清空需真实双人审批且清空事件保留；链校验可检测篡改")
    void complianceAuditClearAndVerifyFlow() throws Exception {
        // B3：创建第二真实用户并登录——审批人必须是独立认证主体
        String officerToken = createAndLoginApprover();
        assertTrue(persistence.auditLog().record("admin", "127.0.0.1",
                "SEED_EVENT", "test-target", "seed"));
        persistence.auditLog().flushNow();
        long before = persistence.auditCount();
        assertTrue(before >= 1);

        // 打开合规开关（热切换，不重启）
        assertEquals(200, send("PUT", "/api/config",
                "{\"compliance\":{\"level2Enabled\":true},"
                        + "\"web\":{\"tls\":{\"terminatedByProxy\":true}}}",
                adminToken).statusCode());
        assertTrue(configManager.current().compliance().level2Enabled());

        // clear-query-log 不得清 audit_logs
        assertEquals(200, send("POST", "/api/maintenance/clear-query-log", "", adminToken)
                .statusCode());
        assertTrue(persistence.auditCount() >= before,
                "合规开启时 clear-query-log 不得清除 audit_logs");

        // 单人不允许审批自己（即使携带自己的有效凭证）
        assertEquals(400, send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"admin\",\"approverToken\":\""
                        + adminToken + "\"}", adminToken).statusCode());

        // B3 负例：缺 approverToken → 400 APPROVER_UNVERIFIED（字符串冒充被锁死）
        HttpResponse<String> noToken = send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"security-officer\"}", adminToken);
        assertEquals(400, noToken.statusCode(), noToken.body());
        assertTrue(noToken.body().contains("APPROVER_UNVERIFIED"),
                "缺审批凭证必须拒绝: " + noToken.body());

        // B3 负例：伪造 approverToken → 400 APPROVER_UNVERIFIED
        HttpResponse<String> forged = send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"security-officer\","
                        + "\"approverToken\":\"forged-token-value\"}", adminToken);
        assertEquals(400, forged.statusCode(), forged.body());
        assertTrue(forged.body().contains("APPROVER_UNVERIFIED"),
                "伪造审批凭证必须拒绝: " + forged.body());

        // B3 负例：approverToken 解出用户与 approver 字段不一致 → APPROVER_MISMATCH
        HttpResponse<String> mismatch = send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"security-officer\","
                        + "\"approverToken\":\"" + adminToken + "\"}", adminToken);
        assertEquals(400, mismatch.statusCode(), mismatch.body());
        assertTrue(mismatch.body().contains("APPROVER_MISMATCH"),
                "凭证与审批人不一致必须拒绝: " + mismatch.body());

        // 二次确认 + 真实双人审批（审批人独立 token）：清空事件自身保留；
        // 客户端 approvalTime 传入值必须被服务端时间覆盖
        HttpResponse<String> clear = send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"security-officer\","
                        + "\"approverToken\":\"" + officerToken + "\","
                        + "\"approvalTime\":\"2026-12-17T10:00:00Z\",\"reason\":\"test\"}",
                adminToken);
        assertEquals(200, clear.statusCode(), clear.body());
        Map<?, ?> clearBody = json(clear);
        assertEquals(Boolean.TRUE, clearBody.get("ok"));
        assertEquals(1L, persistence.auditCount(), "清空后只能保留清空事件");
        AuditLogRecord event = persistence.auditLog().recent(1).get(0);
        assertEquals("AUDIT_LOG_CLEAR", event.action());
        assertTrue(event.details().contains("approver=security-officer"));
        assertTrue(event.details().contains("approvedAt="), "必须记录服务端审批时间");
        assertFalse(event.details().contains("approvedAt=2026-12-17T10:00:00Z"),
                "客户端 approvalTime 必须被忽略");

        // 链校验通过
        Map<?, ?> verify = json(get("/api/v1/logs/audit/verify", adminToken));
        assertEquals(Boolean.TRUE, verify.get("intact"), String.valueOf(verify));

        // 直接篡改清空事件 → 链校验必须失败
        persistence.storage().executeWrite(connection -> {
            try (var statement = connection.createStatement()) {
                return statement.executeUpdate(
                        "UPDATE audit_logs SET details='tampered' WHERE action='AUDIT_LOG_CLEAR'");
            }
        });
        Map<?, ?> broken = json(get("/api/v1/logs/audit/verify", adminToken));
        assertEquals(Boolean.FALSE, broken.get("intact"), String.valueOf(broken));
    }

    // B3 负例：ADMIN 角色调用清空端点 → 403（路由收敛为 SUPER_ADMIN 专属）
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("B3 权限提升：ADMIN 调用审计高危清空返回 403")
    void adminRoleCannotClearAuditLog() throws Exception {
        String admin2Token = createUserAndLogin("ops-admin", "OpsAdmin#2026x", "ADMIN");
        assertEquals(200, send("PUT", "/api/config",
                "{\"compliance\":{\"level2Enabled\":true},"
                        + "\"web\":{\"tls\":{\"terminatedByProxy\":true}}}",
                adminToken).statusCode());

        HttpResponse<String> forbidden = send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"security-officer\"}", admin2Token);
        assertEquals(403, forbidden.statusCode(),
                "ADMIN 必须被拒绝清空审计: " + forbidden.body());
    }

    // B3 负例：链已断裂时清空 → 仍可清空，但清空事件必须携带 chainBroken 断裂状态（不得掩盖篡改）
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("B3：链断裂后清空必须在事件中记录 chainBroken 状态")
    void clearWithBrokenChainRecordsBrokenState() throws Exception {
        String officerToken = createAndLoginApprover();
        assertEquals(200, send("PUT", "/api/config",
                "{\"compliance\":{\"level2Enabled\":true},"
                        + "\"web\":{\"tls\":{\"terminatedByProxy\":true}}}",
                adminToken).statusCode());

        // 合规开启后写入链行，再篡改制造断裂
        assertTrue(persistence.auditLog().record("admin", "127.0.0.1",
                "CHAIN_EVENT_1", "t", "one"));
        persistence.auditLog().flushNow();
        assertTrue(persistence.auditLog().record("admin", "127.0.0.1",
                "CHAIN_EVENT_2", "t", "two"));
        persistence.auditLog().flushNow();
        persistence.storage().executeWrite(connection -> {
            try (var statement = connection.createStatement()) {
                return statement.executeUpdate(
                        "UPDATE audit_logs SET details='tampered' WHERE action='CHAIN_EVENT_2'");
            }
        });
        Map<?, ?> brokenVerify = json(get("/api/v1/logs/audit/verify", adminToken));
        assertEquals(Boolean.FALSE, brokenVerify.get("intact"), String.valueOf(brokenVerify));

        // 断裂状态下清空：业务放行，但断裂状态必须写入清空事件
        HttpResponse<String> clear = send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"security-officer\","
                        + "\"approverToken\":\"" + officerToken + "\",\"reason\":\"cleanup\"}",
                adminToken);
        assertEquals(200, clear.statusCode(), clear.body());
        AuditLogRecord event = persistence.auditLog().recent(1).get(0);
        assertEquals("AUDIT_LOG_CLEAR", event.action());
        assertTrue(event.details().contains("chainBroken=true"),
                "清空事件必须携带 chainBroken 断裂状态: " + event.details());
        assertTrue(event.details().contains("chainBrokenAt="),
                "必须记录断裂点定位: " + event.details());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规关闭：高危审计清空端点拒绝，clear-query-log 恢复历史清空行为")
    void complianceOffRestoresLegacyClear() throws Exception {
        // setUp 为 B2 闸门A约束以合规启动；本用例验证合规关闭行为，先由 SUPER_ADMIN 关闭
        assertEquals(200, send("PUT", "/api/config",
                "{\"compliance\":{\"level2Enabled\":false}}", adminToken).statusCode());
        assertFalse(configManager.current().compliance().level2Enabled());

        assertTrue(persistence.auditLog().record("admin", "127.0.0.1",
                "LEGACY_EVENT", "test-target", "legacy"));
        persistence.auditLog().flushNow();
        assertTrue(persistence.auditCount() >= 1);

        assertEquals(400, send("POST", "/api/v1/logs/audit/clear",
                "{\"confirm\":true,\"approver\":\"security-officer\"}", adminToken).statusCode());
        assertEquals(200, send("POST", "/api/maintenance/clear-query-log", "", adminToken)
                .statusCode());
        // B5 契约修正：MaintenanceController 契约为「执行清理的动作本身会留痕一条记录」。
        // 历史断言 0 依赖 epoch 快照在 poll 前读取的竞态缺陷把该留痕静默丢弃——
        // B5 修复（poll 后捕获 epoch）后清空动作留痕正确落库，仅此一条。
        assertEquals(1L, persistence.auditCount(),
                "合规关闭时恢复旧清空行为：仅保留 CLEAR_QUERY_LOG 自身留痕");
        assertEquals("CLEAR_QUERY_LOG", persistence.auditLog().recent(1).get(0).action(),
                "残留记录必须是清空动作自身的留痕");
        // setUp 为合规启动（B2 闸门A约束），trail 文件可能已由合规阶段生成；
        // 本断言锁死的语义是：合规关闭后的审计写入绝不再落入 append-only 文件
        Path trail = tempDir.resolve("audit_trail.log");
        assertFalse(java.nio.file.Files.exists(trail)
                        && java.nio.file.Files.readString(trail).contains("LEGACY_EVENT"),
                "合规关闭后的审计不得写入 append-only 文件");
    }

    // ===================== 辅助 =====================

    /** 创建审批人用户（ADMIN）并登录返回其 Bearer token。 */
    private String createAndLoginApprover() throws Exception {
        return createUserAndLogin("security-officer", "Approver#2026x", "ADMIN");
    }

    private String createUserAndLogin(String username, String password, String role)
            throws Exception {
        com.example.dns.web.auth.UserService users =
                new com.example.dns.web.auth.UserService(
                        persistence.userStore(), persistence.auditLog(), configManager);
        users.createUser("admin", username, password, role, false);
        return login(username, password);
    }

    private String login(String username, String password) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-Proto", "https")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", username, "password", password)),
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        return String.valueOf(json(response).get("token"));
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