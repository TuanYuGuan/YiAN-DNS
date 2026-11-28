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

import com.example.dns.web.RuleService;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 查询日志快捷规则接口（{@code POST /api/v1/rules/whitelist}、
 * {@code POST /api/v1/rules/blocklist}）测试：真实 HttpServer（端口 0）+
 * 临时目录 {@link RuleService}，验证 HTTP 契约与组内落盘计数。
 *
 * <p>验收点：
 * <ul>
 *   <li>快捷加白 → 200 且 accepted=true，allowlist 本地规则数 +1，规则文件落盘含域名；</li>
 *   <li>快捷拦截 → blocklist 组对称生效；</li>
 *   <li>重复域名 → 400 accepted=false（RuleService 去重裁决）；</li>
 *   <li>缺 domain / 非法 JSON / 非法域名 → 400。</li>
 * </ul>
 */
class RuleQuickAddEndpointTest {

    @TempDir
    Path tempDir;

    private RuleService ruleService;
    private HttpServer server;
    private HttpClient http;
    private String baseUrl;
    private String token;

    @BeforeEach
    void setUp() throws Exception {
        ruleService = new RuleService(tempDir.resolve("rules.txt"));
        AuthService auth = new AuthService("admin", "admin");
        HttpRouter router = new HttpRouter(auth);
        new RuleController(ruleService).register(router);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", router::dispatch);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        token = auth.login("admin", "admin").token();
        http = HttpClient.newHttpClient();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (server != null) {
            server.stop(0);
        }
        if (ruleService != null) {
            ruleService.close();
        }
    }

    // ---------------------------------------------------------------- 用例

    // Test scenario: 快捷加白——域名写入 allowlist 组并落盘，返回 accepted=true。
    @Test
    @DisplayName("快捷加白：allowlist 组计数 +1 且规则文件落盘")
    void quickWhitelistAddsDomainToAllowlist() throws Exception {
        Map<String, Object> body = postJson("/api/v1/rules/whitelist",
                "{\"domain\":\"cn.bing.com\"}", 200);
        assertEquals(Boolean.TRUE, body.get("accepted"), body.toString());
        assertEquals("allowlist", body.get("group"));
        assertEquals(1, ruleService.localRuleCount(RuleService.GROUP_ALLOWLIST));
        assertEquals(0, ruleService.localRuleCount(RuleService.GROUP_BLOCKLIST));
        // 落盘实证：本地规则文件包含该域名行（persistLocalRules 已触发）
        String rulesText = Files.readString(tempDir.resolve("rules.txt"), StandardCharsets.UTF_8);
        assertTrue(rulesText.contains("cn.bing.com"), "规则文件应含 cn.bing.com: " + rulesText);
    }

    // Test scenario: 快捷拦截——blocklist 组对称生效。
    @Test
    @DisplayName("快捷拦截：blocklist 组计数 +1")
    void quickBlocklistAddsDomainToBlocklist() throws Exception {
        Map<String, Object> body = postJson("/api/v1/rules/blocklist",
                "{\"domain\":\"ads.example.com\"}", 200);
        assertEquals(Boolean.TRUE, body.get("accepted"), body.toString());
        assertEquals("blocklist", body.get("group"));
        assertEquals(1, ruleService.localRuleCount(RuleService.GROUP_BLOCKLIST));
        assertEquals(0, ruleService.localRuleCount(RuleService.GROUP_ALLOWLIST));
    }

    // Test scenario: 重复域名——RuleService 去重裁决 accepted=false → 400。
    @Test
    @DisplayName("重复域名返回 400 且 accepted=false")
    void duplicateDomainRejectedWith400() throws Exception {
        postJson("/api/v1/rules/whitelist", "{\"domain\":\"dup.example.com\"}", 200);
        Map<String, Object> second = postJson("/api/v1/rules/whitelist",
                "{\"domain\":\"dup.example.com\"}", 400);
        assertEquals(Boolean.FALSE, second.get("accepted"), second.toString());
        assertEquals(1, ruleService.localRuleCount(RuleService.GROUP_ALLOWLIST),
                "重复添加不应改变规则计数");
    }

    // Test scenario: 缺 domain 字段 → 400 BAD_REQUEST。
    @Test
    @DisplayName("缺 domain 字段返回 400 BAD_REQUEST")
    void missingDomainRejectedWith400() throws Exception {
        Map<String, Object> body = postJson("/api/v1/rules/blocklist", "{}", 400);
        assertEquals("BAD_REQUEST", body.get("code"));
    }

    // Test scenario: 非法域名（RuleParser 校验失败，无有效规则行）→ 400 accepted=false。
    @Test
    @DisplayName("非法域名返回 400 accepted=false")
    void invalidDomainRejectedWith400() throws Exception {
        Map<String, Object> body = postJson("/api/v1/rules/whitelist",
                "{\"domain\":\"###\"}", 400);
        assertEquals(Boolean.FALSE, body.get("accepted"), body.toString());
        assertEquals(0, ruleService.localRuleCount(RuleService.GROUP_ALLOWLIST));
    }

    // Test scenario: 非法 JSON 请求体 → 400 BAD_JSON。
    @Test
    @DisplayName("非法 JSON 请求体返回 400 BAD_JSON")
    void malformedJsonRejectedWith400() throws Exception {
        Map<String, Object> body = postJson("/api/v1/rules/whitelist",
                "{not-json", 400);
        assertEquals("BAD_JSON", body.get("code"));
    }

    // ---------------------------------------------------------------- HTTP 辅助

    /**
     * 发送带 Bearer 鉴权的 POST JSON 请求并断言状态码。
     *
     * @param path            请求路径
     * @param rawBody         原始请求体
     * @param expectedStatus  期望状态码
     * @return 响应 JSON Map
     */
    private Map<String, Object> postJson(String path, String rawBody, int expectedStatus)
            throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(rawBody, StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response =
                http.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(expectedStatus, response.statusCode(), response.body());
        return JsonSupport.readMap(new ByteArrayInputStream(
                response.body().getBytes(StandardCharsets.UTF_8)));
    }
}