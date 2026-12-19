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

package com.example.dns.web.auth;

import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.RuleService;
import com.example.dns.web.WebAdminServer;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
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
 * P1-4 / H5：XFF（X-Forwarded-For）真实客户端 IP 解析（仅 {@code level2Enabled=true} 生效）：
 * <ol>
 *   <li>逐跳剥离纯函数：从右往左跳过可信代理（回环/web.tls.trustedProxies CIDR），
 *       第一个不可信地址=真实客户端；伪造首段永不被采信；垃圾段停止左移；</li>
 *   <li>仅当远端为可信代理时才采信 XFF——不可信来源的 XFF 头整体忽略（红线6）；</li>
 *   <li>e2e：合规开审计 client_ip 取解析后的真实 IP（登录失败/多值伪造场景）；</li>
 *   <li>合规关闭：完全回归历史——不解析 XFF，client_ip=远端地址。</li>
 * </ol>
 * 与 B2 复用同一份 {@code web.tls.trustedProxies} 白名单（零新增配置）。
 */
class XffClientIpResolutionTest {

    @TempDir
    Path tempDir;

    private SqlitePersistenceService persistence;
    private WebAdminServer server;
    private HttpClient client;
    private String baseUrl;

    @BeforeEach
    void setUp() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("h5.db"))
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

    // ===================== A. 逐跳剥离纯函数 =====================

    @Test
    @DisplayName("逐跳剥离：多级链右起第一个不可信地址=真实客户端，伪造首段永不采信")
    void hopByHopStripsTrustedProxiesAndIgnoresForgedHead() {
        // 客户端 203.0.113.7 → 可信反代A(10.1.2.3, CIDR) → 回环代理B 追加后的完整链；
        // 攻击者预填的伪造首段 6.6.6.6 永远轮不到被采信
        List<String> segments = List.of("6.6.6.6", "203.0.113.7", "10.1.2.3", "127.0.0.1");
        String resolved = SecurityAuditFilter.resolveClientIp("127.0.0.1", segments,
                List.of("10.0.0.0/8"));
        assertEquals("203.0.113.7", resolved,
                "必须返回右起第一个不可信地址（真实客户端），伪造首段 6.6.6.6 不得胜出");

        // 单级链：客户端 → 回环反代（最常见部署）
        assertEquals("203.0.113.7",
                SecurityAuditFilter.resolveClientIp("127.0.0.1",
                        List.of("203.0.113.7", "127.0.0.1"), List.of()),
                "单级回环反代必须取到真实客户端");
    }

    @Test
    @DisplayName("逐跳剥离：全可信链返回最左段；垃圾段停止左移退回候选（不采信）")
    void allTrustedChainReturnsLeftmostAndGarbageStops() {
        // 全链命中白名单 → 返回最左可信段（链尽头）
        assertEquals("10.1.2.3",
                SecurityAuditFilter.resolveClientIp("127.0.0.1",
                        List.of("10.1.2.3", "192.168.1.5", "127.0.0.1"),
                        List.of("10.0.0.0/8", "192.168.0.0/16")),
                "全可信链必须返回最左可信段");

        // 垃圾段（非 IP 字面量）：停止左移，退回已确认候选（宁可失真不采信）
        assertEquals("127.0.0.1",
                SecurityAuditFilter.resolveClientIp("127.0.0.1",
                        List.of("1.2.3.4", "not-an-ip", "127.0.0.1"), List.of()),
                "垃圾段必须停止左移并退回候选");

        // 空段（尾逗号）跳过不中断
        assertEquals("203.0.113.7",
                SecurityAuditFilter.resolveClientIp("127.0.0.1",
                        List.of("203.0.113.7", ""), List.of()),
                "空段必须被跳过");
    }

    @Test
    @DisplayName("可信判定：回环恒可信、CIDR 命中可信、非回环无白名单拒绝")
    void trustedHostJudgmentMatchesB2Semantics() {
        assertTrue(SecurityAuditFilter.isTrustedHost("127.0.0.1", null, List.of()),
                "回环恒可信（B2 同口径）");
        assertTrue(SecurityAuditFilter.isTrustedHost("::1", null, List.of()),
                "IPv6 回环恒可信");
        assertTrue(SecurityAuditFilter.isTrustedHost("10.1.2.3", null, List.of("10.0.0.0/8")),
                "命中 trustedProxies CIDR 可信");
        assertFalse(SecurityAuditFilter.isTrustedHost("203.0.113.99", null, List.of()),
                "非回环且无白名单必须拒绝（不可信来源）");
        assertFalse(SecurityAuditFilter.isTrustedHost("203.0.113.99", null,
                        List.of("10.0.0.0/8")),
                "非回环且未命中白名单必须拒绝");
    }

    @Test
    @DisplayName("不可信远端的 XFF 头整体忽略（红线6：伪造 XFF 不污染审计/限流）")
    void xffIgnoredWhenRemoteNotTrusted() throws Exception {
        // 构造远端为非回环地址的请求（CIDR 白名单为空 → 判定不可信）
        FakeExchange exchange = new FakeExchange(
                new InetSocketAddress(java.net.InetAddress.getByName("203.0.113.99"), 44321),
                Map.of("X-Forwarded-For", "6.6.6.6"));
        SecurityAuditFilter filter = new SecurityAuditFilter(persistence.auditLog(), null,
                () -> true, List::of);
        assertEquals("203.0.113.99", filter.clientIp(exchange),
                "不可信远端必须忽略 XFF，直接返回远端地址");
    }

    // ===================== B. e2e：审计 client_ip =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：审计 client_ip 取 XFF 解析后的真实客户端 IP")
    void level2OnUsesResolvedClientIpInAudit() throws Exception {
        // 反代模式登录（须带 XFP），错密码触发 LOGIN_FAILED 审计
        HttpResponse<String> resp = sendLogin("{\"username\":\"admin\",\"password\":\"wrong-pw\"}",
                "203.0.113.7");
        assertEquals(401, resp.statusCode(), "错密码必须 401: " + resp.body());

        AuditLogRecord audit = awaitAudit("LOGIN_FAILED");
        assertEquals("203.0.113.7", audit.clientIp(),
                "合规开启时审计 client_ip 必须是 XFF 解析后的真实客户端 IP，实际: "
                        + audit.clientIp());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开：多值 XFF 首值伪造被忽略，逐跳剥离取真实客户端")
    void level2OnIgnoresForgedLeadingXffSegment() throws Exception {
        HttpResponse<String> resp = sendLogin("{\"username\":\"admin\",\"password\":\"wrong-pw\"}",
                "6.6.6.6, 203.0.113.7");
        assertEquals(401, resp.statusCode(), "错密码必须 401: " + resp.body());

        AuditLogRecord audit = awaitAudit("LOGIN_FAILED");
        assertEquals("203.0.113.7", audit.clientIp(),
                "伪造首段 6.6.6.6 不得胜出，必须取右起第一个不可信地址，实际: "
                        + audit.clientIp());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规关：完全回归历史——不解析 XFF，client_ip=远端地址")
    void level2OffKeepsHistoricalRemoteAddress() throws Exception {
        server.stop();
        server = startServer(loadConfig(false));
        baseUrl = "http://127.0.0.1:" + server.port();

        // 合规关闭无 TLS 要求；带 XFF 也必须被忽略（历史行为：client_ip=remote）
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-For", "203.0.113.7")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"username\":\"admin\",\"password\":\"wrong-pw\"}",
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> resp = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(401, resp.statusCode(), "错密码必须 401: " + resp.body());

        AuditLogRecord audit = awaitAudit("LOGIN_FAILED");
        assertEquals("127.0.0.1", audit.clientIp(),
                "合规关闭时不得解析 XFF，client_ip 必须保持远端地址，实际: " + audit.clientIp());
    }

    // ===================== HTTP / 审计辅助 =====================

    /** 反代模式登录请求：XFP 头过 HTTPS 策略，XFF 头传入待解析的来源链。 */
    private HttpResponse<String> sendLogin(String body, String xff) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-For", xff)
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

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

    /** 最小 HttpExchange 桩：仅支撑 clientIp 解析（远端地址 + 请求头）。 */
    private static final class FakeExchange extends HttpExchange {

        private final Headers requestHeaders = new Headers();
        private final InetSocketAddress remote;

        FakeExchange(InetSocketAddress remote, Map<String, String> headers) {
            this.remote = remote;
            headers.forEach(requestHeaders::set);
        }

        @Override
        public Headers getRequestHeaders() {
            return requestHeaders;
        }

        @Override
        public Headers getResponseHeaders() {
            return new Headers();
        }

        @Override
        public InputStream getRequestBody() {
            return InputStream.nullInputStream();
        }

        @Override
        public OutputStream getResponseBody() {
            return OutputStream.nullOutputStream();
        }

        @Override
        public String getRequestMethod() {
            return "GET";
        }

        @Override
        public java.net.URI getRequestURI() {
            return java.net.URI.create("/");
        }

        @Override
        public Object getAttribute(String name) {
            return null;
        }

        @Override
        public void setAttribute(String name, Object value) {
        }

        @Override
        public void sendResponseHeaders(int rCode, long responseLength) {
        }

        @Override
        public InetSocketAddress getRemoteAddress() {
            return remote;
        }

        @Override
        public InetSocketAddress getLocalAddress() {
            return new InetSocketAddress("127.0.0.1", 80);
        }

        @Override
        public String getProtocol() {
            return "HTTP/1.1";
        }

        @Override
        public com.sun.net.httpserver.HttpPrincipal getPrincipal() {
            return null;
        }

        @Override
        public void setStreams(InputStream i, OutputStream o) {
        }

        @Override
        public int getResponseCode() {
            return -1;
        }

        @Override
        public HttpContext getHttpContext() {
            return null;
        }

        @Override
        public void close() {
        }
    }
}