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

package com.example.dns.web.controller;

import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.WebAdminServer;
import com.example.dns.web.http.JsonSupport;
import com.example.dns.web.license.ApiLicenseClient;
import com.example.dns.web.license.ApiRuleSourceManager;
import com.example.dns.web.license.LicenseSettingsStore;
import com.example.dns.web.license.TelemetryReporter;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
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
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 等保二级两态遥测默认态与审计测试：
 * 社区版默认开启、等保二级默认关闭；存量显式开关值一律尊重；
 * 二级下手动开启/关闭遥测写 {@code TELEMETRY_ENABLED} / {@code TELEMETRY_DISABLED} 审计事件，
 * 非二级下不写这两类事件（逐字节回归）。
 */
class TelemetryConsentLevel2Test {

    @TempDir
    Path tempDir;

    private SqlitePersistenceService persistence;
    private WebAdminServer server;
    private ApiRuleSourceManager sources;
    private TelemetryReporter reporter;
    private HttpServer telemetryStub;
    private HttpClient http;
    private String baseUrl;
    private String token;
    private final AtomicInteger telemetryRequests = new AtomicInteger();

    @AfterEach
    void tearDown() {
        stopServer();
    }

    private void stopServer() {
        if (server != null) {
            server.stop();
            server = null;
        }
        if (reporter != null) {
            reporter.close();
            reporter = null;
        }
        if (sources != null) {
            sources.close();
            sources = null;
        }
        if (telemetryStub != null) {
            telemetryStub.stop(0);
            telemetryStub = null;
        }
        if (persistence != null) {
            persistence.close();
            persistence = null;
        }
    }

    private void startServer(boolean level2) throws Exception {
        stopServer();
        telemetryRequests.set(0);
        telemetryStub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        telemetryStub.createContext("/", this::handleTelemetry);
        telemetryStub.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        telemetryStub.start();
        String stubBaseUrl = "http://127.0.0.1:" + telemetryStub.getAddress().getPort() + "/api";

        String tls = level2 ? "  tls:\n    terminatedByProxy: true\n" : "";
        String compliance = level2 ? "compliance:\n  level2Enabled: true\n" : "";
        Path cfg = tempDir.resolve("config-" + level2 + "-" + System.nanoTime() + ".yaml");
        Files.writeString(cfg, """
                web:
                  bindAddress: 127.0.0.1
                  adminUsername: admin
                  adminPassword: admin
                %slogging:
                  queryLogEnabled: true
                %s""".formatted(tls, compliance), StandardCharsets.UTF_8);
        DnsConfigManager configManager = DnsConfigManager.fromFiles(cfg);
        configManager.load();

        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("p-consent-" + level2 + "-" + System.nanoTime() + ".db"))
                .cleanupOnStartup(false)
                .open();
        Path dataDir = tempDir.resolve("data");
        LicenseSettingsStore store = new LicenseSettingsStore(dataDir, () -> level2);
        ApiLicenseClient client = new ApiLicenseClient(stubBaseUrl);
        sources = ApiRuleSourceManager.open(tempDir.resolve("rules"),
                (url, apiKey, target) -> "".getBytes(StandardCharsets.UTF_8));
        reporter = new TelemetryReporter(client, store,
                () -> new TelemetryReporter.Snapshot(1L, 0L, 0d), "9.9.9");
        reporter.start();
        WebAdminServer.LicenseComponents license = new WebAdminServer.LicenseComponents(
                store, client, sources, reporter);

        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new com.example.dns.web.RuleService(tempDir.resolve("rules.txt")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .license(license)
                .build();
        server.start();

        http = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
        HttpResponse<String> login = send("POST", "/api/auth/login",
                "{\"username\":\"admin\",\"password\":\"admin\"}", null);
        assertEquals(200, login.statusCode(), login.body());
        token = JsonSupport.MAPPER.readTree(login.body()).path("token").asText();
    }

    private void handleTelemetry(HttpExchange exchange) throws IOException {
        telemetryRequests.incrementAndGet();
        exchange.getRequestBody().readAllBytes();
        byte[] response = "{}".getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(202, response.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(response);
        }
        exchange.close();
    }

    private HttpResponse<String> send(String method, String path, String body, String bearer)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-Proto", "https");
        if (bearer != null) {
            builder.header("Authorization", "Bearer " + bearer);
        }
        builder.method(method, HttpRequest.BodyPublishers.ofString(body == null ? "" : body,
                StandardCharsets.UTF_8));
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private JsonNode status() throws Exception {
        HttpResponse<String> response = send("GET", "/api/v1/license/status", null, token);
        assertEquals(200, response.statusCode(), response.body());
        return JsonSupport.MAPPER.readTree(response.body());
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
        throw new AssertionError("5 秒内未落库 action=" + action);
    }

    private long countAudit(String action) throws Exception {
        persistence.auditLog().flushNow();
        return persistence.auditLog().recent(300).stream()
                .filter(r -> action.equals(r.action())).count();
    }

    // Test scenario: 社区版默认开启遥测且首次告知未确认
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void communityDefaultsTelemetryOnAndNoticeUnseen() throws Exception {
        startServer(false);

        JsonNode state = status();
        assertTrue(state.path("telemetryEnabled").asBoolean(), "社区版默认开启遥测");
        assertFalse(state.path("telemetryNoticeSeen").asBoolean(), "首次登录尚未告知");
    }

    // Test scenario: 等保二级默认关闭遥测且零上报
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void level2DefaultsTelemetryOffAndZeroUpload() throws Exception {
        startServer(true);

        JsonNode state = status();
        assertFalse(state.path("telemetryEnabled").asBoolean(), "等保二级默认关闭遥测");
        assertFalse(state.path("telemetryNoticeSeen").asBoolean(), "关闭态仍需首次告知");
        assertEquals(0, telemetryRequests.get(), "二级默认关闭态不得发任何遥测请求");
    }

    // Test scenario: 二级下手动开启/关闭均写审计；非二级下逐字节不写这两类审计
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void level2ManualToggleIsAuditedAndCommunityIsNot() throws Exception {
        startServer(true);
        HttpResponse<String> on = send("PUT", "/api/v1/license/telemetry",
                "{\"enabled\":true}", token);
        assertEquals(200, on.statusCode(), on.body());
        AuditLogRecord enabled = awaitAudit("TELEMETRY_ENABLED");
        assertEquals("admin", enabled.username(), "审计操作者必须取会话");
        assertTrue(enabled.details().contains("Enabled: true"), enabled.details());

        HttpResponse<String> off = send("PUT", "/api/v1/license/telemetry",
                "{\"enabled\":false}", token);
        assertEquals(200, off.statusCode(), off.body());
        AuditLogRecord disabled = awaitAudit("TELEMETRY_DISABLED");
        assertTrue(disabled.details().contains("Enabled: false"), disabled.details());

        stopServer();
        startServer(false);
        assertEquals(200, send("PUT", "/api/v1/license/telemetry",
                "{\"enabled\":false}", token).statusCode());
        assertEquals(200, send("PUT", "/api/v1/license/telemetry",
                "{\"enabled\":true}", token).statusCode());
        assertEquals(0L, countAudit("TELEMETRY_ENABLED"), "非二级不得写遥测开启审计");
        assertEquals(0L, countAudit("TELEMETRY_DISABLED"), "非二级不得写遥测关闭审计");
    }

    // Test scenario: 存量显式开关值在两态切换中均被尊重，不擅自打开或关闭
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void explicitExistingSwitchIsPreservedAcrossLevel2() throws Exception {
        Path dataDir = tempDir.resolve("data");
        Files.createDirectories(dataDir);
        Files.writeString(dataDir.resolve("license.json"),
                "{\"apiKey\":\"\",\"telemetryEnabled\":false,\"telemetryNoticeSeen\":true}",
                StandardCharsets.UTF_8);
        startServer(false);
        assertFalse(status().path("telemetryEnabled").asBoolean(),
                "存量显式 false 在社区版下必须保留");
        assertTrue(status().path("telemetryNoticeSeen").asBoolean());

        stopServer();
        Files.writeString(dataDir.resolve("license.json"),
                "{\"apiKey\":\"\",\"telemetryEnabled\":true,\"telemetryNoticeSeen\":true}",
                StandardCharsets.UTF_8);
        startServer(true);
        assertTrue(status().path("telemetryEnabled").asBoolean(),
                "存量显式 true 在二级下必须尊重（管理员已显式授权）");
    }
}