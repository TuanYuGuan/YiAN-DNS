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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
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

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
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

    private DnsConfigManager loadConfig() throws Exception {
        DnsConfigManager configManager = DnsConfigManager.fromFiles(
                tempDir.resolve("config.yaml"));
        configManager.load();
        return configManager;
    }

    private WebAdminServer buildServer(DnsConfigManager configManager, InetSocketAddress bind)
            throws Exception {
        return WebAdminServer.builder(bind)
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(10))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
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