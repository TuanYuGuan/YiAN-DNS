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
import com.example.dns.web.RuleService;
import com.example.dns.web.UpstreamStateResetter;
import com.example.dns.web.WebAdminServer;
import com.example.dns.web.http.JsonSupport;
import org.junit.jupiter.api.AfterEach;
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
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link UpstreamController} 单元测试：
 * 覆盖 POST /api/upstream/reset 的成功响应、未装配重置动作时的 503 降级、以及 Bearer 鉴权保护。
 */
public class UpstreamControllerTest {

    private static final String RESET_MESSAGE = "已重置 2 个上游节点的熔断与 RTT 状态";

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private HttpClient client;
    private String baseUrl;
    private String token;
    private final AtomicInteger resetInvocations = new AtomicInteger();

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
            server = null;
        }
    }

    // 场景：装配了重置动作时，接口调用一次并原样返回受影响节点数
    @Test
    void resetEndpointInvokesResetterAndReturnsAffectedNodeCount() throws Exception {
        startServer(() -> {
            resetInvocations.incrementAndGet();
            return RESET_MESSAGE;
        });

        HttpResponse<String> response = post("/api/upstream/reset", true);

        assertEquals(200, response.statusCode());
        Map<?, ?> body = json(response.body());
        assertEquals(Boolean.TRUE, body.get("ok"), "重置成功时 ok 必须为 true");
        assertEquals(RESET_MESSAGE, body.get("message"), "接口必须原样返回重置结果描述");
        assertEquals(1, resetInvocations.get(), "每次请求必须且只调用一次重置动作");
    }

    // 场景：未装配重置动作（如独立启动 Web 管理面）时返回 503，且不抛未捕获异常
    @Test
    void resetEndpointReturns503WhenResetterMissing() throws Exception {
        startServer(null);

        HttpResponse<String> response = post("/api/upstream/reset", true);

        assertEquals(503, response.statusCode());
        Map<?, ?> body = json(response.body());
        assertEquals("UNAVAILABLE", body.get("code"), "缺少重置动作时必须返回 UNAVAILABLE");
        String message = String.valueOf(body.get("message"));
        assertTrue(message.contains("上游状态重置不可用"),
                "503 响应必须给出可读且指明原因的描述，实际: " + message);
        assertEquals(0, resetInvocations.get(), "未装配动作时不得发生任何重置调用");
    }

    // 场景：重置接口属于受保护接口，未携带 token 必须返回 401
    @Test
    void resetEndpointRejectsRequestWithoutToken() throws Exception {
        startServer(() -> {
            resetInvocations.incrementAndGet();
            return RESET_MESSAGE;
        });

        HttpResponse<String> response = post("/api/upstream/reset", false);

        assertEquals(401, response.statusCode());
        assertEquals("UNAUTHORIZED", json(response.body()).get("code"));
        assertEquals(0, resetInvocations.get(), "鉴权失败时不得触发重置");
    }

    private void startServer(UpstreamStateResetter resetter) throws Exception {
        DnsConfigManager configManager = DnsConfigManager.fromFiles();
        configManager.load();
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .queryLog(QueryLogService.inMemory(1_000))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .upstreamStateResetter(resetter)
                .build();
        server.start();
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
        token = login();
    }

    private String login() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", "admin", "password", "admin")),
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "前置条件：管理员登录必须成功");
        Object issued = json(response.body()).get("token");
        assertNotNull(issued, "登录响应必须包含 token");
        assertFalse(issued.toString().isBlank(), "token 不得为空串");
        return issued.toString();
    }

    private HttpResponse<String> post(String path, boolean withToken) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .POST(HttpRequest.BodyPublishers.ofString("", StandardCharsets.UTF_8));
        if (withToken) {
            builder.header("Authorization", "Bearer " + token);
        }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static Map<?, ?> json(String body) throws Exception {
        return JsonSupport.read(
                new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)), Map.class);
    }
}