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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 默认管理员首次登录强制改密端到端测试（开启 enforceInitialPasswordChange）：
 * <ol>
 *   <li>admin/admin 登录返回 {@code passwordChangeRequired=true}；</li>
 *   <li>未改密前访问业务接口返回 403 {@code PASSWORD_CHANGE_REQUIRED}；</li>
 *   <li>修改密码接口（白名单）可访问，改密成功后同一会话立即恢复访问（200）；</li>
 *   <li>旧密码失效、新密码可登录。</li>
 * </ol>
 */
class FirstLoginPasswordChangeTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private HttpClient client;
    private String baseUrl;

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
    @DisplayName("默认管理员首次登录强制改密，改密前业务接口 409，改密后恢复")
    void firstLoginRequiresPasswordChange() throws Exception {
        Map<?, ?> login = json(post("/api/auth/login",
                "{\"username\":\"admin\",\"password\":\"admin\"}", null));
        assertEquals("SUPER_ADMIN", login.get("role"));
        assertEquals(Boolean.TRUE, login.get("passwordChangeRequired"), "初始默认管理员必须标记强制改密");
        String token = String.valueOf(login.get("token"));

        // /api/auth/me 豁免且返回 mustChangePassword=true（供前端弹不可关闭弹窗）
        HttpResponse<String> me = get("/api/auth/me", token);
        assertEquals(200, me.statusCode(), "me 在强制改密期间必须可访问（豁免）");
        assertEquals(Boolean.TRUE, json(me).get("mustChangePassword"),
                "me 必须返回 mustChangePassword=true");

        HttpResponse<String> blocked = get("/api/status", token);
        assertEquals(409, blocked.statusCode(), "未改密前访问业务接口必须 409（后端不可绕过）");
        assertEquals("PASSWORD_CHANGE_REQUIRED", json(blocked).get("code"));

        assertEquals(200, post("/api/v1/admin/users/change-password",
                "{\"oldPassword\":\"admin\",\"newPassword\":\"NewP@ssw0rd2026\"}", token).statusCode(),
                "改密接口（白名单）必须可访问");

        assertEquals(200, get("/api/status", token).statusCode(),
                "改密成功后同一会话应立即恢复访问（无需重登）");

        // 旧密码失效、新密码可登录
        assertEquals(401, post("/api/auth/login",
                "{\"username\":\"admin\",\"password\":\"admin\"}", null).statusCode());
        assertEquals(200, post("/api/auth/login",
                "{\"username\":\"admin\",\"password\":\"NewP@ssw0rd2026\"}", null).statusCode());
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .GET().build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, String body, String token) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private Map<?, ?> json(HttpResponse<String> response) throws Exception {
        return JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)),
                Map.class);
    }
}