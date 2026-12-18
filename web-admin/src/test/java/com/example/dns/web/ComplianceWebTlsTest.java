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

import com.example.dns.config.ConfigValidationException;
import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.web.http.JsonSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P0-3 管理面加密端到端验收：
 * <ol>
 *   <li>开启合规 + 配置证书：HttpsServer 启动、强制回环、HTTPS 200 + HSTS、明文请求被拒；</li>
 *   <li>开启合规 + 前置反代：HTTP 仅回环，缺 X-Forwarded-Proto=https 返回 400，带 https 200 + HSTS；</li>
 *   <li>关闭合规：HTTP 明文 200 且无 HSTS（完全回归历史行为）；</li>
 *   <li>开启合规但缺证书：配置校验拒绝并指向 web.tls.certFile/keyFile。</li>
 * </ol>
 */
class ComplianceWebTlsTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private com.example.dns.storage.SqlitePersistenceService persistence;

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
        }
        if (persistence != null) {
            persistence.close();
            persistence = null;
        }
    }

    @Test
    @Timeout(value = 120, unit = TimeUnit.SECONDS)
    @DisplayName("开启合规 + 内置证书：HTTPS 200 + HSTS + 强制回环 + 明文被拒")
    void builtInHttpsEnabled() throws Exception {
        TestCertificates.PemFiles certs = TestCertificates.generate(tempDir);
        DnsConfigManager configManager = loadConfig();
        configManager.updateOverlay(Map.<String, Object>of(
                "compliance", Map.of("level2Enabled", true),
                "web", Map.of("tls", Map.of(
                        "certFile", certs.certFile().toString(),
                        "keyFile", certs.keyFile().toString(),
                        "hstsEnabled", true,
                        "terminatedByProxy", false))));
        server = buildServer(configManager, new InetSocketAddress("0.0.0.0", 0));
        server.start();

        assertTrue(server.localAddress().getAddress().isLoopbackAddress(),
                "合规开启时 web.bindAddress 必须被强制为回环");

        HttpClient httpsClient = trustAllClient();
        HttpResponse<String> response = httpsClient.send(get("https://127.0.0.1:"
                + server.port() + "/"), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "HTTPS 管理面必须可访问");
        assertEquals("max-age=31536000; includeSubDomains",
                response.headers().firstValue("Strict-Transport-Security").orElse(null));

        boolean plainRejected;
        try {
            HttpResponse<String> plain = HttpClient.newHttpClient().send(
                    get("http://127.0.0.1:" + server.port() + "/"),
                    HttpResponse.BodyHandlers.ofString());
            plainRejected = plain.statusCode() >= 400;
        } catch (java.io.IOException e) {
            plainRejected = true;
        }
        assertTrue(plainRejected, "HTTPS 端口不得接受明文 HTTP 请求");
    }

    @Test
    @Timeout(value = 120, unit = TimeUnit.SECONDS)
    @DisplayName("开启合规 + 前置反代：无 XFP 拒绝，XFP=https 放行并注入 HSTS")
    void proxyTlsMode() throws Exception {
        DnsConfigManager configManager = loadConfig();
        configManager.updateOverlay(Map.<String, Object>of(
                "compliance", Map.of("level2Enabled", true),
                "web", Map.of("tls", Map.of(
                        "hstsEnabled", true,
                        "terminatedByProxy", true))));
        server = buildServer(configManager, new InetSocketAddress("0.0.0.0", 0));
        server.start();
        assertTrue(server.localAddress().getAddress().isLoopbackAddress(),
                "反代模式下管理面也必须只监听回环");

        HttpClient client = HttpClient.newHttpClient();
        HttpResponse<String> blocked = client.send(get("http://127.0.0.1:"
                + server.port() + "/"), HttpResponse.BodyHandlers.ofString());
        assertEquals(400, blocked.statusCode(), "缺少 X-Forwarded-Proto: https 必须拒绝");
        assertTrue(blocked.body().contains("HTTPS_REQUIRED"));

        HttpRequest forwarded = HttpRequest.newBuilder(URI.create("http://127.0.0.1:"
                        + server.port() + "/"))
                .header("X-Forwarded-Proto", "https")
                .GET()
                .build();
        HttpResponse<String> allowed = client.send(forwarded, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, allowed.statusCode(), "反代透传 https 后必须放行");
        assertEquals("max-age=31536000; includeSubDomains",
                allowed.headers().firstValue("Strict-Transport-Security").orElse(null));
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("关闭合规：HTTP 明文 200 且无 HSTS（完全回归）")
    void plainHttpUnchangedWhenComplianceOff() throws Exception {
        DnsConfigManager configManager = loadConfig();
        server = buildServer(configManager, new InetSocketAddress("0.0.0.0", 0));
        server.start();

        HttpResponse<String> response = HttpClient.newHttpClient().send(
                get("http://127.0.0.1:" + server.port() + "/"),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "关闭合规时 HTTP 明文必须正常");
        assertNull(response.headers().firstValue("Strict-Transport-Security").orElse(null),
                "关闭合规时必须无 HSTS 残留");
    }

    @Test
    @DisplayName("开启合规但未配置证书：配置校验拒绝并指向 web.tls.certFile")
    void missingCertificateRejectedByValidation() throws Exception {
        DnsConfigManager configManager = loadConfig();
        ConfigValidationException error = assertThrows(ConfigValidationException.class,
                () -> configManager.updateOverlay(Map.of("compliance",
                        Map.of("level2Enabled", true))));
        assertTrue(error.errors().stream()
                        .anyMatch(item -> item.path().equals("web.tls.certFile")),
                "错误必须指向 web.tls.certFile: " + error.errors());
    }

    // ===================== B2 负例：运行时开合规 fail-closed 与 XFP 末跳语义 =====================

    // B2 负例 1（闸门 A）：HTTP 明文监听 → 运行时 PUT 开合规 → 400 LISTENER_NOT_SECURE，
    // 且配置不落盘（level2Enabled 仍为 false）
    @Test
    @Timeout(value = 120, unit = TimeUnit.SECONDS)
    @DisplayName("B2 闸门A：明文监听上运行时开启合规被拒绝且配置不变")
    void runtimeEnableComplianceOnPlainListenerRejected() throws Exception {
        TestCertificates.PemFiles certs = TestCertificates.generate(tempDir);
        DnsConfigManager configManager = loadConfig();
        server = buildServer(configManager, new InetSocketAddress("0.0.0.0", 0));
        server.start();
        String token = login();

        String certPath = certs.certFile().toString().replace("\\", "\\\\");
        String keyPath = certs.keyFile().toString().replace("\\", "\\\\");
        String patch = """
                {"compliance":{"level2Enabled":true},"web":{"tls":{
                "certFile":"%s","keyFile":"%s","hstsEnabled":true,"terminatedByProxy":false}}}"""
                .formatted(certPath, keyPath);
        HttpResponse<String> rejected = put("/api/config", token, patch);
        assertEquals(400, rejected.statusCode(), "明文监听上开启合规必须被拒绝");
        assertTrue(rejected.body().contains("LISTENER_NOT_SECURE"),
                "必须返回 LISTENER_NOT_SECURE: " + rejected.body());

        HttpResponse<String> after = get("/api/config", token);
        assertEquals(200, after.statusCode());
        assertTrue(after.body().contains("\"level2Enabled\":false"),
                "被拒绝后 level2Enabled 必须保持 false（配置不落盘）: " + after.body());
    }

    // B2 负例 2（闸门 B）：绕过 HTTP 闸门A 直改配置（模拟配置文件热加载）开启合规，
    // 明文监听不安全态 → 全管理面请求 fail-closed 403 LISTENER_NOT_SECURE
    @Test
    @Timeout(value = 120, unit = TimeUnit.SECONDS)
    @DisplayName("B2 闸门B：合规开启而监听仍明文时管理面全请求 fail-closed")
    void failClosedWhenComplianceForcedOnPlainListener() throws Exception {
        TestCertificates.PemFiles certs = TestCertificates.generate(tempDir);
        DnsConfigManager configManager = loadConfig();
        server = buildServer(configManager, new InetSocketAddress("0.0.0.0", 0));
        server.start();

        // 直改配置（不经 HTTP 闸门A）：等价于配置文件热加载路径
        configManager.updateOverlay(Map.of(
                "compliance", Map.of("level2Enabled", true),
                "web", Map.of("tls", Map.of(
                        "certFile", certs.certFile().toString(),
                        "keyFile", certs.keyFile().toString(),
                        "terminatedByProxy", false))));
        assertTrue(configManager.current().compliance().level2Enabled(),
                "前置条件：合规已通过配置层开启");

        HttpResponse<String> dashboard = HttpClient.newHttpClient().send(
                get("http://127.0.0.1:" + server.port() + "/"),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(403, dashboard.statusCode(),
                "合规开+明文监听：匿名 dashboard 也必须 fail-closed");
        assertTrue(dashboard.body().contains("LISTENER_NOT_SECURE"),
                "必须返回 LISTENER_NOT_SECURE: " + dashboard.body());
    }

    // B2 负例 3：多值 X-Forwarded-Proto 不得被首值绕过（末跳语义）
    @Test
    @Timeout(value = 120, unit = TimeUnit.SECONDS)
    @DisplayName("B2：多值 XFP 取最后一跳，首值 https 不得绕过")
    void multiValueXfpNotBypassedByFirstValue() throws Exception {
        DnsConfigManager configManager = loadConfig();
        configManager.updateOverlay(Map.<String, Object>of(
                "compliance", Map.of("level2Enabled", true),
                "web", Map.of("tls", Map.of(
                        "hstsEnabled", false,
                        "terminatedByProxy", true))));
        server = buildServer(configManager, new InetSocketAddress("0.0.0.0", 0));
        server.start();
        HttpClient client = HttpClient.newHttpClient();

        // 单头逗号多值：首值 https、末值 http → 按末值判定不安全
        HttpResponse<String> commaBypass = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/"))
                        .header("X-Forwarded-Proto", "https, http")
                        .GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(400, commaBypass.statusCode(),
                "首值 https 不得绕过（末值 http）: " + commaBypass.body());

        // 双同名头：先 https 后 http → 取列表末元素 http → 拒绝
        HttpResponse<String> twinHeaders = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/"))
                        .header("X-Forwarded-Proto", "https")
                        .header("X-Forwarded-Proto", "http")
                        .GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(400, twinHeaders.statusCode(),
                "双头场景必须取末跳而非首值: " + twinHeaders.body());

        // 末值 https → 放行（正向对照，证明末跳语义而非一律拒绝）
        HttpResponse<String> lastHopHttps = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/"))
                        .header("X-Forwarded-Proto", "http, https")
                        .GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, lastHopHttps.statusCode(),
                "末跳为 https 时必须放行: " + lastHopHttps.body());
    }

    private String login() throws Exception {
        HttpResponse<String> response = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port()
                                + "/api/auth/login"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                                JsonSupport.write(Map.of("username", "admin", "password", "admin"))))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "测试登录必须成功: " + response.body());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                Map.class);
        return String.valueOf(body.get("token"));
    }

    private HttpResponse<String> put(String path, String token, String json) throws Exception {
        return HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + path))
                        .header("Content-Type", "application/json")
                        .header("Authorization", "Bearer " + token)
                        .PUT(HttpRequest.BodyPublishers.ofString(json))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        return HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + path))
                        .header("Authorization", "Bearer " + token)
                        .GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private DnsConfigManager loadConfig() throws Exception {
        DnsConfigManager configManager = DnsConfigManager.fromFiles(
                tempDir.resolve("config.yaml"));
        configManager.load();
        return configManager;
    }

    private WebAdminServer buildServer(DnsConfigManager configManager, InetSocketAddress bind)
            throws Exception {
        // P1-H1：合规开启时组件缺失即拒绝管理面启动——本测试聚焦 TLS 闸门语义，
        // 必须注入完整 SQLite 组件（审计/用户体系随之前置就绪），不改变任何断言
        if (persistence == null) {
            persistence = com.example.dns.storage.SqlitePersistenceService.builder()
                    .dbFile(tempDir.resolve("tls-test.db"))
                    .cleanupOnStartup(false)
                    .open();
        }
        return WebAdminServer.builder(bind)
                .configManager(configManager)
                .auth(new com.example.dns.web.auth.AuthService("admin", "admin"))
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(10))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .build();
    }

    private static HttpRequest get(String url) {
        return HttpRequest.newBuilder(URI.create(url)).GET().build();
    }

    private static HttpClient trustAllClient() throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[]{new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }}, new SecureRandom());
        return HttpClient.newBuilder().sslContext(context).build();
    }
}