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

import com.example.dns.web.auth.AuthService;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.example.dns.web.license.ApiLicenseClient;
import com.example.dns.web.license.ApiRuleSourceManager;
import com.example.dns.web.license.ClientIdentityStore;
import com.example.dns.web.license.LicenseSettingsStore;
import com.example.dns.web.license.TelemetryReporter;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 首次登录遥测隐私说明（告知）状态测试：
 * 首次登录弹窗判定依据 = {@code telemetryNoticeSeen == false}，用户确认后按实例持久化，
 * 重启/再次登录不再重复弹；关闭态同样弹一次；告知状态不改变遥测开关。
 */
class TelemetryNoticeTest {

    @TempDir
    Path tempDir;

    private LicenseSettingsStore store;
    private ApiRuleSourceManager sources;
    private TelemetryReporter reporter;
    private HttpServer server;
    private HttpClient http;
    private String baseUrl;
    private String token;

    @BeforeEach
    void setUp() throws Exception {
        store = new LicenseSettingsStore(tempDir.resolve("data"));
        sources = ApiRuleSourceManager.open(tempDir.resolve("rules"),
                (url, apiKey, target) -> "".getBytes(StandardCharsets.UTF_8));
        ApiLicenseClient client = new ApiLicenseClient("http://127.0.0.1:1/api");
        ClientIdentityStore identity = new ClientIdentityStore(tempDir.resolve("identity"));
        reporter = new TelemetryReporter(client, store, identity,
                () -> new TelemetryReporter.Snapshot(1L, 0L, 0d), "9.9.9");

        AuthService auth = new AuthService("admin", "admin");
        HttpRouter router = new HttpRouter(auth);
        new LicenseController(store, client, sources, reporter).register(router);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", router::dispatch);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        token = auth.login("admin", "admin").token();
        http = HttpClient.newHttpClient();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
        if (reporter != null) {
            reporter.close();
            reporter = null;
        }
        if (sources != null) {
            sources.close();
        }
    }

    private HttpResponse<String> send(String method, String path, String body, String bearer)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json");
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


    // Test scenario: 首次登录 status 返回未告知（弹窗条件成立），确认后持久化且不再重复弹
    @Test
    void firstLoginNoticeShownOnceThenPersistedAcrossRestart() throws Exception {
        assertFalse(status().path("telemetryNoticeSeen").asBoolean(),
                "首次登录应处于未告知状态，前端据此弹一次隐私说明");

        HttpResponse<String> confirm = send("PUT", "/api/v1/license/notice",
                "{\"telemetryNoticeSeen\":true}", token);
        assertEquals(200, confirm.statusCode(), confirm.body());
        assertTrue(JsonSupport.MAPPER.readTree(confirm.body())
                .path("telemetryNoticeSeen").asBoolean());

        assertTrue(status().path("telemetryNoticeSeen").asBoolean(),
                "确认后再次登录不应再弹");
        assertTrue(new LicenseSettingsStore(tempDir.resolve("data")).current().telemetryNoticeSeen(),
                "已告知状态必须按实例持久化，重启后仍不再弹");
    }

    // Test scenario: 关闭态首次登录仍需弹一次告知，且确认告知不改变遥测开关
    @Test
    void noticeShownWhenTelemetryDisabledAndDoesNotAlterSwitch() throws Exception {
        HttpResponse<String> off = send("PUT", "/api/v1/license/telemetry",
                "{\"enabled\":false}", token);
        assertEquals(200, off.statusCode(), off.body());

        JsonNode before = status();
        assertFalse(before.path("telemetryEnabled").asBoolean());
        assertFalse(before.path("telemetryNoticeSeen").asBoolean(),
                "关闭态也应弹一次隐私说明");

        assertEquals(200, send("PUT", "/api/v1/license/notice",
                "{\"telemetryNoticeSeen\":true}", token).statusCode());

        JsonNode after = status();
        assertTrue(after.path("telemetryNoticeSeen").asBoolean());
        assertFalse(after.path("telemetryEnabled").asBoolean(),
                "确认告知不得改动遥测开关");
    }

    // Test scenario: 告知状态请求体非法返回 400，未授权返回 401
    @Test
    void noticeRejectsMalformedBodyAndUnauthorized() throws Exception {
        HttpResponse<String> bad = send("PUT", "/api/v1/license/notice", "{\"other\":true}", token);
        assertEquals(400, bad.statusCode(), bad.body());
        assertEquals("BAD_REQUEST", JsonSupport.MAPPER.readTree(bad.body()).path("code").asText());
        assertFalse(store.current().telemetryNoticeSeen());

        HttpResponse<String> unauthorized = send("PUT", "/api/v1/license/notice",
                "{\"telemetryNoticeSeen\":true}", null);
        assertEquals(401, unauthorized.statusCode(), unauthorized.body());
        assertFalse(store.current().telemetryNoticeSeen());
    }
}