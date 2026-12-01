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
import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.http.JsonSupport;
import com.example.dns.zone.ReloadableZoneManager;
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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 审计埋点端到端测试（等保合规修复回归）：实跑 JDK HttpServer + SQLite 临时库，
 * 逐项验证三类合规缺陷的修复：
 * <ol>
 *   <li>任务 2：DDNS 更新成功 → {@code DDNS_UPDATE} 落库；Zone 创建 → {@code ZONE_UPDATE} 落库；</li>
 *   <li>任务 3：登录失败 401 → {@code LOGIN_FAILED}；同 IP 60 秒超 5 次 →
 *       {@code BRUTE_FORCE_DETECTED}；无 Bearer 访问受保护接口 → 路由层
 *       {@code LOGIN_FAILED}；DDNS 防篡改 403 → {@code FORBIDDEN_ACCESS}；</li>
 *   <li>任务 1：VIP 队列打满 → metrics {@code dns.audit.dropped_total} 递增，
 *       并经 {@code GET /api/metrics} 暴露。</li>
 * </ol>
 */
class AuditTrailEndpointTest {

    private static final String EXAMPLE_ZONE = """
            $TTL 300
            $ORIGIN example.com.
            home IN A 192.0.2.10
            """;

    private static final String BASIC_ADMIN = "Basic " + Base64.getEncoder()
            .encodeToString("admin:admin".getBytes(StandardCharsets.UTF_8));

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private InMemoryMetricsRegistry metrics;
    private ReloadableZoneManager zoneManager;
    private HttpClient client;
    private String baseUrl;

    @BeforeEach
    void setUp() throws Exception {
        Path zones = tempDir.resolve("zones");
        Files.createDirectories(zones.resolve("default"));
        Files.writeString(zones.resolve("default").resolve("example.com.zone"),
                EXAMPLE_ZONE, StandardCharsets.UTF_8);
        zoneManager = new ReloadableZoneManager(zones);
        zoneManager.reload();

        DnsConfigManager configManager = DnsConfigManager.fromFiles();
        configManager.load();

        metrics = new InMemoryMetricsRegistry();
        // 与 dns-proxy 生产装配同构：审计丢弃回调桥接到 metrics 指标
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .auditDropListener(total -> metrics.incrementCounter("dns.audit.dropped_total"))
                .open();

        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(metrics)
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .zoneManager(zoneManager)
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
        if (zoneManager != null) {
            zoneManager.close();
        }
    }

    @Test
    @DisplayName("DDNS 更新成功写入 DDNS_UPDATE 审计（任务 2：无痕篡改修复）")
    void ddnsUpdateSuccessWritesAudit() throws Exception {
        HttpResponse<String> response = ddns("?domain=home.example.com&ip=203.0.113.77");
        assertEquals(200, response.statusCode());

        AuditLogRecord row = awaitAudit("DDNS_UPDATE", "home.example.com");
        assertEquals("admin", row.username(), "操作者必须是管理员账号");
        assertEquals("127.0.0.1", row.clientIp(), "必须记录客户端 IP");
        assertTrue(row.details().contains("Domain: home.example.com"),
                "详情必须包含域名，实际: " + row.details());
        assertTrue(row.details().contains("IP: 203.0.113.77"),
                "详情必须包含新 IP，实际: " + row.details());
        assertTrue(row.details().contains("View: default"),
                "详情必须包含视图，实际: " + row.details());
    }

    @Test
    @DisplayName("登录失败 401 写 LOGIN_FAILED；同 IP 6 次失败触发 BRUTE_FORCE_DETECTED")
    void loginFailureWritesAuditAndBruteForceAlert() throws Exception {
        for (int i = 0; i < 6; i++) {
            HttpResponse<String> response = postJson("/api/auth/login",
                    JsonSupport.write(Map.of("username", "admin", "password", "wrong-" + i)));
            assertEquals(401, response.statusCode());
        }
        List<AuditLogRecord> failed = awaitAudits("LOGIN_FAILED", "auth", 6);
        assertEquals(6, failed.size(), "6 次密码错误必须全部落库");
        assertTrue(failed.stream().allMatch(r -> "admin".equals(r.username())),
                "LOGIN_FAILED 必须记录尝试的用户名");

        AuditLogRecord brute = awaitAudit("BRUTE_FORCE_DETECTED", "auth");
        assertEquals("admin", brute.username());
        assertTrue(brute.details().contains("IP 封禁"),
                "防刷告警必须给出处置建议，实际: " + brute.details());
        long alerts = persistence.auditLog().recent(200).stream()
                .filter(row -> "BRUTE_FORCE_DETECTED".equals(row.action()))
                .count();
        assertEquals(1, alerts, "同一 60 秒窗口内防刷告警只允许触发一次（防刷屏）");
    }

    @Test
    @DisplayName("无 Bearer 访问受保护接口 401 → 路由层写入 LOGIN_FAILED")
    void bearerMissingOnProtectedRouteWritesLoginFailed() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/zones/status"))
                .GET()
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(401, response.statusCode());

        AuditLogRecord row = awaitAudit("LOGIN_FAILED", "auth");
        assertTrue(row.details().contains("Bearer"),
                "路由层 401 必须说明 Bearer 缺失/无效，实际: " + row.details());
    }

    @Test
    @DisplayName("DDNS 防篡改 403 → FORBIDDEN_ACCESS（记录 Basic 用户名与 URI）")
    void forbiddenAccessWritesAudit() throws Exception {
        HttpResponse<String> response =
                ddns("?domain=nosuch.example.com&ip=203.0.113.5");
        assertEquals(403, response.statusCode());

        AuditLogRecord row = awaitAudit("FORBIDDEN_ACCESS", "web");
        assertEquals("admin", row.username(), "Basic 认证成功后的 403 必须可反解操作者");
        assertEquals("127.0.0.1", row.clientIp());
        assertTrue(row.details().contains("URI: /api/v1/ddns/update"),
                "越权探测必须记录请求 URI，实际: " + row.details());
    }

    @Test
    @DisplayName("Zone 创建成功写入 ZONE_UPDATE 审计（任务 2：Zone 管理留痕）")
    void zoneCreateWritesAudit() throws Exception {
        String token = login();
        HttpResponse<String> response = postJson("/api/v1/zones",
                JsonSupport.write(Map.of(
                        "zoneName", "audit.example", "view", "default", "type", "FORWARD")),
                "Bearer " + token);
        assertEquals(200, response.statusCode());

        AuditLogRecord row = awaitAudit("ZONE_UPDATE", "audit.example");
        assertEquals("admin", row.username(), "必须反解 Bearer 会话用户名");
        assertTrue(row.details().contains("Zone: audit.example"),
                "详情必须包含 Zone 名，实际: " + row.details());
        assertTrue(row.details().contains("Action: create"),
                "详情必须包含动作，实际: " + row.details());
    }

    @Test
    @DisplayName("VIP 队列打满：降级落盘兜底零丢弃（MiMO 修复后等保绝对底线）")
    void vipQueueOverflowFallsBackWithZeroDrop() throws Exception {
        long before = metrics.getCounterValue("dns.audit.dropped_total");
        boolean allAccepted = true;
        for (int i = 0; i < 100_000; i++) {
            if (!persistence.auditLog().record("flood", "198.51.100.1",
                    "LOGIN_FAILED", "auth", "overflow-" + i)) {
                allAccepted = false;
                break;
            }
        }
        assertTrue(allAccepted, "10 万条灌入必须全部被保留（入队或降级落盘），绝不允许丢弃");
        assertEquals(0, persistence.auditLog().droppedCount(),
                "降级通道启用时队列满必须降级落盘（audit_fallback.log），不允许出现丢弃");
        Path fallback = tempDir.resolve("audit_fallback.log");
        assertTrue(Files.exists(fallback) && Files.size(fallback) > 0,
                "超出 2048 VIP 容量的条目必须降级写入 audit_fallback.log");
        assertEquals(before, metrics.getCounterValue("dns.audit.dropped_total"),
                "零丢弃时 dns.audit.dropped_total 不应递增");

        // /api/metrics 暴露链路保持可用：零丢弃时 dropped_total 不虚报
        String token = login();
        HttpResponse<String> metricsResponse = get("/api/metrics", token);
        assertEquals(200, metricsResponse.statusCode());
        Map<?, ?> body = json(metricsResponse);
        Map<?, ?> counters = (Map<?, ?>) body.get("counters");
        assertNotNull(counters, "/api/metrics 必须返回 counters 快照");
        Object value = counters.get("dns.audit.dropped_total");
        if (value != null) {
            assertEquals(0, ((Number) value).longValue(),
                    "零丢弃时暴露的 dns.audit.dropped_total 必须为 0");
        }
    }

    /** 轮询等待一条审计落库（异步 offer → 后台批量写，轮询上限 5 秒）。 */
    private AuditLogRecord awaitAudit(String action, String target) throws Exception {
        long deadline = System.currentTimeMillis() + 5_000;
        while (System.currentTimeMillis() < deadline) {
            List<AuditLogRecord> rows = persistence.auditLog().recent(50);
            for (AuditLogRecord row : rows) {
                if (action.equals(row.action())
                        && (target == null || target.equals(row.target()))) {
                    return row;
                }
            }
            Thread.sleep(50);
        }
        throw new AssertionError("5 秒内未在 audit_logs 表找到 action=" + action
                + " target=" + target + " 的审计记录");
    }

    /** 轮询等待至少 expected 条指定 action/target 的审计落库。 */
    private List<AuditLogRecord> awaitAudits(String action, String target, int expected)
            throws Exception {
        long deadline = System.currentTimeMillis() + 5_000;
        List<AuditLogRecord> matched = List.of();
        while (System.currentTimeMillis() < deadline) {
            matched = persistence.auditLog().recent(200).stream()
                    .filter(row -> action.equals(row.action())
                            && (target == null || target.equals(row.target())))
                    .toList();
            if (matched.size() >= expected) {
                return matched;
            }
            Thread.sleep(50);
        }
        throw new AssertionError("5 秒内未凑齐 action=" + action + " 的 " + expected
                + " 条审计记录，实际 " + matched.size());
    }

    private String login() throws Exception {
        HttpResponse<String> response = postJson("/api/auth/login",
                JsonSupport.write(Map.of("username", "admin", "password", "admin")));
        assertEquals(200, response.statusCode());
        Map<?, ?> body = json(response);
        assertNotNull(body.get("token"));
        return body.get("token").toString();
    }

    private HttpResponse<String> ddns(String query) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/ddns/update" + query))
                .header("Authorization", BASIC_ADMIN)
                .GET()
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> postJson(String path, String json) throws Exception {
        return postJson(path, json, null);
    }

    private HttpResponse<String> postJson(String path, String json, String authorization)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
        if (authorization != null) {
            builder.header("Authorization", authorization);
        }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static Map<?, ?> json(HttpResponse<String> response) throws Exception {
        return JsonSupport.read(new ByteArrayInputStream(
                response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
    }
}