/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 */

package com.example.dns.web.controller;

import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.AuditLogService;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.WebAdminServer;
import com.example.dns.web.http.JsonSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PSK 掩码 Bug 修复 + Token 式交互回归（P1 缺陷修复轮）。
 *
 * <p>覆盖：① {@link ConfigController#maskPsk} 脱敏预览格式；② GET /api/config 下发脱敏预览（非明文、
 * 非 {@code "******"}）；③ PUT 占位 {@code "******"} 保值（preserveMaskedSecrets）；④ PUT 新明文
 * 覆盖 + {@code PSK_RESET} 审计落库（details 不含明文）；⑤ PUT 6 位非法值被后端严格校验拒绝；
 * ⑥ 合规关闭（level2=false）时上述全部生效（Bug 修复非新增合规能力，不受开关控制）。</p>
 */
class ConfigControllerPskMaskingTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private DnsConfigManager configManager;
    private SqlitePersistenceService persistence;
    private AuditLogService auditLog;
    private HttpClient client;
    private String baseUrl;
    private String token;

    /** 既有测试同款合法 PSK（Base64 编码 32 字节，44 字符）。 */
    private static final String PSK_A =
            "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    /** 第二把合法 PSK（全 1 字节 Base64），用于重置场景。 */
    private static final String PSK_B =
            Base64.getEncoder().encodeToString(new byte[32]);

    @BeforeEach
    void setUp() throws Exception {
        configManager = DnsConfigManager.fromFiles();
        configManager.load();
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .open();
        auditLog = persistence.auditLog();
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(1000))
                .plugins(List.of())
                .ruleService(new com.example.dns.web.RuleService(
                        tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .restartHandler(() -> {})
                .shutdownHandler(() -> {})
                .build();
        server.start();
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
        token = login("admin", "admin");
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
    @DisplayName("maskPsk：首4+****+后6，空=空串，短值整体****，不含明文中段")
    void maskPskFormatsCorrectly() {
        assertEquals("", ConfigController.maskPsk(null), "null 返回空串");
        assertEquals("", ConfigController.maskPsk(""), "空串返回空串");
        assertEquals("****", ConfigController.maskPsk("short"), "短值整体掩码");
        assertEquals("MDEy****NkZWY=", ConfigController.maskPsk(PSK_A),
                "44 字符 PSK：首4+****+后6");
        String masked = ConfigController.maskPsk(PSK_B);
        assertTrue(masked.length() == 14 && masked.contains("****"),
                "脱敏预览 14 字符且含 ****: " + masked);
        assertFalse(masked.contains(PSK_B.substring(4, 38)),
                "脱敏预览不得包含原 PSK 中段 34 字符");
    }

    @Test
    @DisplayName("PSK 端到端：脱敏下发 + 占位保值 + 重置审计 + 严格校验 + 合规关闭回归")
    void pskMaskingEndToEnd() throws Exception {
        // 合规默认关闭（fromFiles 加载默认配置）；本轮为 Bug 修复，交互不受 level2 控制
        Map<?, ?> initial = jsonGet("/api/config");
        Map<?, ?> compliance = (Map<?, ?>) initial.get("compliance");
        assertEquals(Boolean.FALSE, compliance.get("level2Enabled"),
                "默认配置合规关闭，后续断言即关闭态回归");

        // ① 设置初始 PSK（启用 yianlink，端口 16833 避开默认 53/6833 冲突）
        assertEquals(200, putYianLink(true, 16833, PSK_A).statusCode(),
                "设置初始合法 PSK 应成功");

        // ② GET 下发脱敏预览（非明文、非 ******）
        Map<?, ?> afterSet = jsonGet("/api/config");
        Map<?, ?> yianLink = (Map<?, ?>) afterSet.get("yianlink");
        String maskedA = ConfigController.maskPsk(PSK_A);
        assertEquals(maskedA, yianLink.get("psk"),
                "GET 必须下发脱敏预览（首4+****+后6）");
        assertFalse(PSK_A.equals(yianLink.get("psk")), "GET 不得回显明文 PSK");
        assertFalse("******".equals(yianLink.get("psk")), "GET 不得下发旧占位 ******");

        // ③ PUT 占位 ****** → 保值（原 PSK 不变）
        HttpResponse<String> placeholder = putYianLink(true, 16833, "******");
        assertEquals(200, placeholder.statusCode(), "占位提交应成功");
        Map<?, ?> afterPlaceholder = jsonGet("/api/config");
        assertEquals(maskedA, ((Map<?, ?>) afterPlaceholder.get("yianlink")).get("psk"),
                "占位提交后原 PSK 必须保持不变（preserveMaskedSecrets 保值）");

        // ④ PUT 新明文 PSK_B → 覆盖 + PSK_RESET 审计（details 不含明文）
        HttpResponse<String> reset = putYianLink(true, 16833, PSK_B);
        assertEquals(200, reset.statusCode(), "重置为新合法 PSK 应成功");
        String maskedB = ConfigController.maskPsk(PSK_B);
        assertEquals(maskedB,
                ((Map<?, ?>) jsonGet("/api/config").get("yianlink")).get("psk"),
                "重置后 GET 必须下发新 PSK 的脱敏预览");
        assertTrue(awaitPskResetAudit(10_000L),
                "重置 PSK 必须写 PSK_RESET 审计日志（target=yianlink.psk, details 不含明文）");

        // ⑤ PUT 6 位非法值 → 后端严格校验拒绝（不放宽）
        HttpResponse<String> rejected = putYianLink(true, 16833, "abcdef");
        assertEquals(400, rejected.statusCode(),
                "6 位非 Base64 PSK 必须被后端严格校验拒绝（不放宽校验强度）");

        // ⑥ 关闭态回归：level2=false 时脱敏下发 + 占位保值 + 严格校验均生效（已在上述断言中覆盖）
        assertEquals(Boolean.FALSE,
                ((Map<?, ?>) jsonGet("/api/config").get("compliance")).get("level2Enabled"),
                "合规关闭态下 PSK 交互仍生效（Bug 修复非新增合规能力）");
    }

    @Test
    @DisplayName("上游条目 PSK：脱敏下发 + 占位保值 + 重置审计（address 匹配）")
    void upstreamPskMaskingEndToEnd() throws Exception {
        // 设置一个 YIANLINK 上游条目
        String body = JsonSupport.write(Map.of(
                "upstreams", List.of(Map.of(
                        "address", "yianlink://192.0.2.5:6833",
                        "protocol", "YIANLINK",
                        "psk", PSK_A))));
        HttpResponse<String> set = send("PUT", "/api/config", body);
        assertEquals(200, set.statusCode(), "设置 YIANLINK 上游应成功");

        // GET 下发脱敏预览
        List<?> upstreams = (List<?>) jsonGet("/api/config").get("upstreams");
        Map<?, ?> first = (Map<?, ?>) upstreams.get(0);
        assertEquals(ConfigController.maskPsk(PSK_A), first.get("psk"),
                "上游 PSK 必须脱敏下发");

        // 占位保值
        String placeholderBody = JsonSupport.write(Map.of(
                "upstreams", List.of(Map.of(
                        "address", "yianlink://192.0.2.5:6833",
                        "protocol", "YIANLINK",
                        "psk", "******"))));
        assertEquals(200, send("PUT", "/api/config", placeholderBody).statusCode(),
                "上游占位提交应成功");
        List<?> afterPlaceholder = (List<?>) jsonGet("/api/config").get("upstreams");
        assertEquals(ConfigController.maskPsk(PSK_A),
                ((Map<?, ?>) afterPlaceholder.get(0)).get("psk"),
                "上游占位提交后原 PSK 保持不变（按 address 匹配保值）");

        // 重置新值 + PSK_RESET 审计
        String resetBody = JsonSupport.write(Map.of(
                "upstreams", List.of(Map.of(
                        "address", "yianlink://192.0.2.5:6833",
                        "protocol", "YIANLINK",
                        "psk", PSK_B))));
        assertEquals(200, send("PUT", "/api/config", resetBody).statusCode(),
                "上游重置新 PSK 应成功");
        assertTrue(awaitUpstreamPskResetAudit(10_000L),
                "上游重置 PSK 必须写 PSK_RESET 审计（target=upstreams[...].psk）");
    }

    // ===================== 辅助方法 =====================

    private HttpResponse<String> putYianLink(boolean enabled, int port, String psk)
            throws Exception {
        String body = JsonSupport.write(Map.of("yianlink", Map.of(
                "enabled", enabled, "port", port, "psk", psk)));
        return send("PUT", "/api/config", body);
    }

    private Map<?, ?> jsonGet(String path) throws Exception {
        HttpResponse<String> res = get(path);
        assertEquals(200, res.statusCode(), "GET " + path + " 应成功: " + res.body());
        return JsonSupport.read(
                new ByteArrayInputStream(res.body().getBytes(StandardCharsets.UTF_8)), Map.class);
    }

    private boolean awaitPskResetAudit(long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            for (AuditLogRecord r : auditLog.recent(200)) {
                if ("PSK_RESET".equals(r.action())
                        && "yianlink.psk".equals(r.target())
                        && "action=reset".equals(r.details())
                        && !r.details().contains(PSK_A) && !r.details().contains(PSK_B)) {
                    return true;
                }
            }
            Thread.sleep(100);
        }
        return false;
    }

    private boolean awaitUpstreamPskResetAudit(long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            for (AuditLogRecord r : auditLog.recent(200)) {
                if ("PSK_RESET".equals(r.action())
                        && r.target().startsWith("upstreams[")
                        && r.target().endsWith("].psk")
                        && !r.details().contains(PSK_A) && !r.details().contains(PSK_B)) {
                    return true;
                }
            }
            Thread.sleep(100);
        }
        return false;
    }

    private String login(String user, String password) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", user, "password", password)),
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "登录应成功: " + response.body());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        Object issued = body.get("token");
        assertNotNull(issued, "登录响应应包含 token");
        return issued.toString();
    }

    private HttpResponse<String> get(String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .GET().build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String path, String jsonBody)
            throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .method(method, HttpRequest.BodyPublishers.ofString(
                        jsonBody == null ? "" : jsonBody, StandardCharsets.UTF_8))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }
}