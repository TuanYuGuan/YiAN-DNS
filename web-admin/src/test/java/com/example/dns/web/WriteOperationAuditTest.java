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
import com.example.dns.web.controller.RuleController;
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
 * P1-8 / P1-4：RuleController 与 AI 引擎写操作审计补全（仅 {@code level2Enabled=true} 生效）：
 * <ol>
 *   <li>文本规则族（追加/替换/快捷放行拦截）：成功 {@code RULE_UPDATE}（group 为 target，
 *       Mode/Lines/Added/组计数摘要），校验拒绝/!accepted {@code RULE_REJECTED}——
 *       <b>规则内容全文不入审计</b>（只体量摘要）；快捷模式域名完整记录（资源标识非敏感）；</li>
 *   <li>远程源族：{@code RULE_SOURCE_UPDATE}/{@code RULE_SOURCE_REJECTED}——
 *       <b>URL 剥离 query/fragment 脱敏</b>（订阅凭据绝不入库，对齐 H2 先例）；
 *       删除反查前值 before{name,url} 留痕；刷新记作用域与触发数；</li>
 *   <li>AI 引擎触发：{@code AI_ENGINE_CHECK}/{@code AI_ENGINE_CHECK_REJECTED}——仅埋点
 *       不改对齐逻辑；异常消息截断（不含 API Key，密钥仅存在于请求头）；</li>
 *   <li>操作者/H5 真实 IP 复用（clientIp 实例口径，XFF 经可信回环解析）；</li>
 *   <li>403（RBAC）由 H8 拦截器留痕 FORBIDDEN_ACCESS，业务层结构上不双记；</li>
 *   <li>合规关闭：新埋点完全不记（既有 ACTION 不受影响），逐字节回归；</li>
 *   <li>非阻塞：全部经 AuditLogService 既有异步 offer 通道（轮询可见，无同步落盘）。
 *       CONFIG 域写审计（含 AI 配置键）已由 ConfigController CONFIG_UPDATE 达标，零触碰。</li>
 * </ol>
 */
class WriteOperationAuditTest {

    @TempDir
    Path tempDir;

    private SqlitePersistenceService persistence;
    private WebAdminServer server;
    private HttpClient client;
    private String baseUrl;
    private String adminToken;
    private RuleService ruleService;

    @BeforeEach
    void setUp() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("p18.db"))
                .cleanupOnStartup(false)
                .open();
        ruleService = new RuleService(tempDir.resolve("rules.txt"));
        server = startServer(loadConfig(true));
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
        adminToken = login("admin", "admin");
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
                .ruleService(ruleService)
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .build();
        adminServer.start();
        return adminServer;
    }

    // ===================== HTTP / 审计辅助 =====================

    private String login(String user, String password) throws Exception {
        HttpResponse<String> response = send("POST", "/api/auth/login",
                JsonSupport.write(Map.of("username", user, "password", password)),
                null, null);
        assertEquals(200, response.statusCode(), "前置登录必须成功: " + response.body());
        return String.valueOf(JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)),
                Map.class).get("token"));
    }

    private HttpResponse<String> send(String method, String path, String body,
                                      String token, String xff) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-Proto", "https");
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        if (xff != null) {
            builder.header("X-Forwarded-For", xff);
        }
        builder.method(method, HttpRequest.BodyPublishers.ofString(
                body == null ? "" : body, StandardCharsets.UTF_8));
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** 轮询等待 action 审计落库（异步 VIP 队列，上限 5 秒）——同步验证非阻塞 offer 通路。 */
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
        throw new AssertionError("5 秒内未落库 action=" + action + "（非阻塞 offer 通路失效？）");
    }

    private long countAudit(String action) throws Exception {
        persistence.auditLog().flushNow();
        return persistence.auditLog().recent(300).stream()
                .filter(r -> action.equals(r.action())).count();
    }

    private static Map<?, ?> json(HttpResponse<String> response) throws Exception {
        return JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)),
                Map.class);
    }

    // ===================== 文本规则族 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("快捷放行成功：RULE_UPDATE 落库（操作者/IP/Mode/Domain 摘要），全文不入库")
    void quickWhitelistWritesRuleUpdateAudit() throws Exception {
        HttpResponse<String> resp = send("POST", "/api/v1/rules/whitelist",
                "{\"domain\":\"partner-allow.example.cn\"}", adminToken, null);
        assertEquals(200, resp.statusCode(), resp.body());

        AuditLogRecord audit = awaitAudit("RULE_UPDATE");
        assertEquals("admin", audit.username(), "操作者必须取会话");
        assertEquals("127.0.0.1", audit.clientIp(), "无 XFF 时取远端（H5 口径一致）");
        assertTrue(audit.details().contains("Mode: quick-allow"), audit.details());
        assertTrue(audit.details().contains("Domain: partner-allow.example.cn"),
                "快捷模式域名作为资源标识必须完整记录: " + audit.details());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("追加规则：XFF 可信回环 → client_ip 取真实 IP；行数摘要替代全文入库")
    void appendRuleUsesResolvedClientIpAndSummary() throws Exception {
        HttpResponse<String> resp = send("POST", "/api/rules",
                JsonSupport.write(Map.of("group", "blocklist", "content",
                        "evil-a.example\nevil-b.example\n")),
                adminToken, "203.0.113.42");
        assertEquals(200, resp.statusCode(), resp.body());

        AuditLogRecord audit = awaitAudit("RULE_UPDATE");
        assertEquals("203.0.113.42", audit.clientIp(),
                "必须复用 H5 clientIp 解析口径（可信回环逐跳剥离），不新写解析");
        assertTrue(audit.details().contains("Mode: append"), audit.details());
        assertTrue(audit.details().contains("Lines: 2"), audit.details());
        assertFalse(audit.details().contains("evil-a.example"),
                "规则内容全文绝不允许进入审计（防膨胀+防敏感外泄）: " + audit.details());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("校验拒绝（空 content）：RULE_REJECTED 落库且响应仍 400")
    void ruleValidationFailureWritesRejectedAudit() throws Exception {
        HttpResponse<String> resp = send("POST", "/api/rules",
                "{\"content\":\"   \"}", adminToken, null);
        assertEquals(400, resp.statusCode(), resp.body());

        AuditLogRecord audit = awaitAudit("RULE_REJECTED");
        assertEquals("admin", audit.username());
        assertTrue(audit.details().contains("Mode: append"), audit.details());
        assertTrue(audit.details().contains("content missing"), audit.details());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("替换校验拒绝（缺 content）：RULE_REJECTED 带 Mode: replace 落库")
    void replaceRejectedWritesAudit() throws Exception {
        HttpResponse<String> resp = send("PUT", "/api/rules",
                JsonSupport.write(Map.of("group", "rewrite")), adminToken, null);
        assertEquals(400, resp.statusCode(), resp.body());

        AuditLogRecord audit = awaitAudit("RULE_REJECTED");
        assertTrue(audit.details().contains("Mode: replace"), audit.details());
        assertTrue(audit.details().contains("content missing"), audit.details());
    }

    // ===================== 远程源族 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("新增源：RULE_SOURCE_UPDATE 落库，URL 的 query 凭据被剥离绝不入库")
    void addSourceWritesAuditWithUrlMasking() throws Exception {
        HttpResponse<String> resp = send("POST", "/api/rules/sources",
                JsonSupport.write(Map.of("name", "feeds",
                        "url", "https://rules.example.org/list.txt?token=SECRET-123&k=abc",
                        "group", "blocklist", "intervalSeconds", 3600, "enabled", true)),
                adminToken, null);
        assertEquals(200, resp.statusCode(), resp.body());

        AuditLogRecord audit = awaitAudit("RULE_SOURCE_UPDATE");
        assertTrue(audit.details().contains("Action: add"), audit.details());
        assertTrue(audit.details().contains("https://rules.example.org/list.txt"),
                "scheme://host/path 必须保留（目标资源标识）: " + audit.details());
        assertFalse(audit.details().contains("SECRET-123"),
                "URL query 凭据绝不入审计（H2 脱敏先例对齐）: " + audit.details());
        assertFalse(audit.details().contains("token="), audit.details());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("非法源（非 URL）：RULE_SOURCE_REJECTED 落库且响应仍 400")
    void invalidSourceWritesRejectedAudit() throws Exception {
        HttpResponse<String> resp = send("POST", "/api/rules/sources",
                JsonSupport.write(Map.of("name", "bad", "url", "ftp://x", "group", "blocklist")),
                adminToken, null);
        assertEquals(400, resp.statusCode(), resp.body());

        AuditLogRecord audit = awaitAudit("RULE_SOURCE_REJECTED");
        assertTrue(audit.details().contains("Action: add"), audit.details());
        assertTrue(audit.details().contains("Reason"), audit.details());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("删除源：before{name,url 掩码} 前值留痕；不存在 id 记 REJECTED NOT_FOUND")
    void removeSourceWritesBeforeValueAudit() throws Exception {
        HttpResponse<String> created = send("POST", "/api/rules/sources",
                JsonSupport.write(Map.of("name", "to-remove",
                        "url", "https://cdn.example.net/blocklist.txt?key=XYZ",
                        "group", "blocklist", "intervalSeconds", 3600, "enabled", true)),
                adminToken, null);
        assertEquals(200, created.statusCode(), created.body());
        String id = String.valueOf(json(created).get("id"));

        HttpResponse<String> removed = send("DELETE",
                "/api/rules/sources?id=" + id, null, adminToken, null);
        assertEquals(200, removed.statusCode(), removed.body());

        persistence.auditLog().flushNow();
        List<AuditLogRecord> removes = persistence.auditLog().recent(300).stream()
                .filter(r -> "RULE_SOURCE_UPDATE".equals(r.action())
                        && r.details().contains("Action: remove"))
                .toList();
        assertEquals(1, removes.size());
        AuditLogRecord audit = removes.get(0);
        assertTrue(audit.details().contains("name=to-remove"), audit.details());
        assertTrue(audit.details().contains("https://cdn.example.net/blocklist.txt"),
                audit.details());
        assertFalse(audit.details().contains("key=XYZ"),
                "前值 URL 同样脱敏: " + audit.details());

        HttpResponse<String> missing = send("DELETE", "/api/rules/sources?id=no-such",
                null, adminToken, null);
        assertEquals(404, missing.statusCode(), missing.body());
        AuditLogRecord rejected = awaitAudit("RULE_SOURCE_REJECTED");
        assertTrue(rejected.details().contains("NOT_FOUND")
                        || rejected.details().contains("BAD_REQUEST"),
                rejected.details());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("刷新源：RULE_SOURCE_UPDATE action=refresh 记作用域与触发数")
    void refreshWritesScopedAudit() throws Exception {
        HttpResponse<String> resp = send("POST", "/api/rules/sources/refresh", null,
                adminToken, null);
        assertEquals(200, resp.statusCode(), resp.body());

        AuditLogRecord audit = awaitAudit("RULE_SOURCE_UPDATE");
        assertTrue(audit.details().contains("Action: refresh"), audit.details());
        assertTrue(audit.details().contains("Scope: all"),
                "刷新作用域必须进 details: " + audit.details());
    }

    // ===================== AI 引擎 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("AI 立即对齐：facade 缺位记 REJECTED，绑定成功记 AI_ENGINE_CHECK（不改推理逻辑）")
    void aiEngineCheckWritesDualAudit() throws Exception {
        HttpResponse<String> first = send("POST", "/api/v1/ai/engine/check", null,
                adminToken, null);
        assertEquals(200, first.statusCode(), first.body());
        assertEquals(Boolean.FALSE, json(first).get("ok"), "facade 默认未装配");

        AuditLogRecord rejected = awaitAudit("AI_ENGINE_CHECK_REJECTED");
        assertEquals("ai-engine", rejected.target());
        assertFalse(rejected.details().toLowerCase(java.util.Locale.ROOT).contains("apikey"),
                "审计 reason 不得携带密钥内容: " + rejected.details());
        long rejectedCount = countAudit("AI_ENGINE_CHECK_REJECTED");

        server.stop();
        // 绑定可运行 trigger 的 facade：对齐动作仅被触发（异步语义），审计同步记成功
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(loadConfig(true))
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(10))
                .plugins(List.of())
                .ruleService(ruleService)
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .aiEngine(new WebAdminServer.AiEngineFacade(
                        () -> Map.of("available", true),
                        () -> "{\"versions\":[]}",
                        () -> {
                        }))
                .build();
        server.start();
        baseUrl = "http://127.0.0.1:" + server.port();
        adminToken = login("admin", "admin");

        HttpResponse<String> second = send("POST", "/api/v1/ai/engine/check", null,
                adminToken, null);
        assertEquals(200, second.statusCode(), second.body());
        assertEquals(Boolean.TRUE, json(second).get("ok"));

        AuditLogRecord ok = awaitAudit("AI_ENGINE_CHECK");
        assertEquals("admin", ok.username());
        // 双态事件分列计数：REJECTED 不增长（新 server 会话内只有成功）
        assertEquals(rejectedCount, countAudit("AI_ENGINE_CHECK_REJECTED"),
                "成功触发不得记 REJECTED（双态分列）");
    }

    // ===================== 403 不双记 / 合规关回归 / maskUrl =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("RBAC 403（VIEWER）：仅 H8 拦截器 FORBIDDEN_ACCESS，业务层无 RULE_* 双记")
    void forbiddenAccessNotDoubleLogged() throws Exception {
        persistence.userStore().insertUser("viewer-w",
                PasswordHasher.hash("View3r!Passw0rd"), "VIEWER", false);
        String viewer = login("viewer-w", "View3r!Passw0rd");

        HttpResponse<String> resp = send("POST", "/api/rules",
                JsonSupport.write(Map.of("group", "blocklist", "content", "x.example\n")),
                viewer, null);
        assertEquals(403, resp.statusCode(), resp.body());

        awaitAudit("FORBIDDEN_ACCESS");   // H8 拦截器留痕（既有）
        assertEquals(0, countAudit("RULE_REJECTED"),
                "handler 未执行，业务层结构上不可能双记");
        assertEquals(0, countAudit("RULE_UPDATE"));
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规关回归：写操作照常成功但新审计完全静默（既有 CONFIG 链不受影响）")
    void level2OffWritesSucceedWithoutNewAudit() throws Exception {
        server.stop();
        server = startServer(loadConfig(false));
        baseUrl = "http://127.0.0.1:" + server.port();
        adminToken = login("admin", "admin");

        HttpResponse<String> ok = send("POST", "/api/v1/rules/whitelist",
                "{\"domain\":\"legacy.example\"}", adminToken, null);
        assertEquals(200, ok.statusCode(),
                "关闭态写操作成功语义不变: " + ok.body());

        HttpResponse<String> ai = send("POST", "/api/v1/ai/engine/check", null,
                adminToken, null);
        assertEquals(200, ai.statusCode());

        assertEquals(0, countAudit("RULE_UPDATE"));
        assertEquals(0, countAudit("RULE_SOURCE_UPDATE"));
        assertEquals(0, countAudit("AI_ENGINE_CHECK"));
        assertNotNull(ok.body());

        HttpResponse<String> wildcardOk = send("POST", "/api/rules",
                "{\"content\":\"*.ex.com web.ex1.com\",\"group\":\"rewrite\"}",
                adminToken, null);
        assertEquals(200, wildcardOk.statusCode(), wildcardOk.body());
        HttpResponse<String> wildcardRejected = send("POST", "/api/rules",
                "{\"content\":\"*.ex.com web.ex.com\",\"group\":\"rewrite\"}",
                adminToken, null);
        assertEquals(400, wildcardRejected.statusCode(), wildcardRejected.body());
        assertTrue(wildcardRejected.body().contains("通配符源的目标不能指向同域或其子域"));
        assertEquals(0, countAudit("RULE_UPDATE"), "关闭态新审计保持静默");
        assertEquals(0, countAudit("RULE_REJECTED"), "关闭态拒绝审计保持静默");
    }

    @Test
    @DisplayName("maskUrl 纯函数：query/fragment 剥离、无凭据原样、null 安全")
    void maskUrlGrammarClasses() {
        // 语料四类：带 query（剥离）、带 fragment（剥离）、干净 URL（原样）、null/空
        assertEquals("https://a.example/list.txt",
                RuleController.maskUrl("https://a.example/list.txt?token=x&y=1"));
        assertEquals("https://a.example/list.txt",
                RuleController.maskUrl("https://a.example/list.txt#frag"));
        assertEquals("https://a.example/p",
                RuleController.maskUrl("https://a.example/p?safe=1"),
                "含 ? 即整体剥离 query（不区分参数是否敏感——凭据识别不可靠，宁可多剥）");
        assertEquals("ftp://plain/path", RuleController.maskUrl("ftp://plain/path"));
        assertEquals("", RuleController.maskUrl(null));
        assertEquals("", RuleController.maskUrl("   "));
    }
}