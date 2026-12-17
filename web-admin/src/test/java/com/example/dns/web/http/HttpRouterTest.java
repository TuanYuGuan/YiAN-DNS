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

package com.example.dns.web.http;

import com.example.dns.web.auth.AuthService;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * 路径模板路由测试：精确路由优先于模板、模板匹配传参、
 * 路径参数覆盖同名 query 参数、段数不符返回 404。
 * 真实 HttpServer（port 0）+ Bearer 会话驱动。
 */
class HttpRouterTest {

    private HttpServer server;
    private HttpClient client;
    private String baseUrl;
    private String token;

    /** 模板路由 handler 捕获到的 query 快照（含路径参数）。 */
    private final Map<String, String> captured = new ConcurrentHashMap<>();
    /** handler 命中标记：exact / template。 */
    private final String[] hit = new String[1];

    @BeforeEach
    void setUp() throws Exception {
        captured.clear();
        hit[0] = null;

        AuthService auth = new AuthService("admin", "admin");
        HttpRouter router = new HttpRouter(auth);

        // 精确路由与模板路由覆盖同一路径字面量
        router.get("/api/v1/rules/sources/list", (exchange, query) -> {
            hit[0] = "exact";
            captured.clear();
            captured.putAll(query);
            HttpRouter.respondJson(exchange, 200, Map.of("hit", "exact"));
        });
        router.template("GET", "/api/v1/rules/sources/{sourceId}",
                (exchange, query) -> {
                    hit[0] = "template";
                    captured.clear();
                    captured.putAll(query);
                    HttpRouter.respondJson(exchange, 200,
                            Map.of("hit", "template", "sourceId", String.valueOf(query.get("sourceId"))));
                });

        // 路径参数覆盖同名 query 参数
        router.template("GET", "/users/{id}", (exchange, query) -> {
            hit[0] = "template";
            captured.clear();
            captured.putAll(query);
            HttpRouter.respondJson(exchange, 200, Map.of("id", String.valueOf(query.get("id"))));
        });

        // 不同段数模板路由共存（DELETE 3 段 vs POST 4 段，method 与段数双重区分）
        router.template("DELETE", "/api/v1/rules/sources/{sourceId}",
                (exchange, query) -> {
                    hit[0] = "delete";
                    captured.clear();
                    captured.putAll(query);
                    HttpRouter.respondJson(exchange, 200,
                            Map.of("hit", "delete", "sourceId", String.valueOf(query.get("sourceId"))));
                });
        router.template("POST", "/api/v1/rules/sources/{sourceId}/refresh",
                (exchange, query) -> {
                    hit[0] = "refresh";
                    captured.clear();
                    captured.putAll(query);
                    HttpRouter.respondJson(exchange, 200,
                            Map.of("hit", "refresh", "sourceId", String.valueOf(query.get("sourceId"))));
                });

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", router::dispatch);
        server.setExecutor(java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();

        token = auth.login("admin", "admin").token();
        assertNotNull(token, "登录应签发 token");
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    private HttpResponse<String> get(String pathAndQuery) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + pathAndQuery))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /** 任意方法的带鉴权请求（供 DELETE/POST 模板共存用例使用）。 */
    private HttpResponse<String> send(String method, String pathAndQuery) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + pathAndQuery))
                .header("Authorization", "Bearer " + token)
                .method(method, HttpRequest.BodyPublishers.noBody())
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private Map<?, ?> body(HttpResponse<String> response) throws java.io.IOException {
        return JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
    }

    @Test
    void exactRouteTakesPrecedenceOverTemplate() throws Exception {
        client = HttpClient.newHttpClient();
        HttpResponse<String> response = get("/api/v1/rules/sources/list");
        assertEquals(200, response.statusCode());
        assertEquals("exact", body(response).get("hit"),
                "精确路由必须优先于同形模板路由");
        assertEquals("exact", hit[0]);
    }

    @Test
    void templateRouteMatchesWithPathParam() throws Exception {
        client = HttpClient.newHttpClient();
        HttpResponse<String> response = get("/api/v1/rules/sources/abc-123");
        assertEquals(200, response.statusCode());
        assertEquals("template", body(response).get("hit"));
        assertEquals("abc-123", body(response).get("sourceId"),
                "模板 {sourceId} 段应捕获路径参数");
        assertEquals("abc-123", captured.get("sourceId"));
    }

    @Test
    void pathParamOverridesQueryParam() throws Exception {
        client = HttpClient.newHttpClient();
        HttpResponse<String> response = get("/users/42?id=99");
        assertEquals(200, response.statusCode());
        assertEquals("42", body(response).get("id"),
                "路径参数必须覆盖同名 query 参数");
        assertEquals("42", captured.get("id"));

    }

    @Test
    void templateRouteDoesNotMatchWrongSegmentCount() throws Exception {
        client = HttpClient.newHttpClient();
        // /users/{id} 仅 2 段；多一段不得落入模板
        HttpResponse<String> response = get("/users/42/extra");
        assertEquals(404, response.statusCode());
        Map<?, ?> err = body(response);
        assertEquals("NOT_FOUND", err.get("code"));
    }

    @Test
    void templateRouteWithoutAuthReturns401() throws Exception {
        client = HttpClient.newHttpClient();
        HttpRequest request = HttpRequest.newBuilder(
                        URI.create(baseUrl + "/api/v1/rules/sources/abc-123"))
                .GET()
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(401, response.statusCode());
        assertEquals("UNAUTHORIZED", body(response).get("code"));
    }

    // Test scenario: DELETE（3 段式）与 POST .../refresh（4 段式）不同段数模板路由共存，
    // 各自按 method+段数正确命中；同路径但 method 不匹配时返回 404 而非误路由
    @Test
    void templateRoutesWithDifferentSegmentCountsCoexist() throws Exception {
        client = HttpClient.newHttpClient();

        // DELETE /api/v1/rules/sources/abc（5 段路径，模板 3 段式写法）→ 命中 DELETE 路由
        HttpResponse<String> delete = send("DELETE", "/api/v1/rules/sources/abc");
        assertEquals(200, delete.statusCode(), delete.body());
        assertEquals("delete", hit[0], "应命中 DELETE 模板路由");
        assertEquals("delete", body(delete).get("hit"));
        assertEquals("abc", body(delete).get("sourceId"));
        assertEquals("abc", captured.get("sourceId"));

        // POST /api/v1/rules/sources/abc/refresh（4 段式）→ 命中 refresh 路由
        HttpResponse<String> refresh = send("POST", "/api/v1/rules/sources/abc/refresh");
        assertEquals(200, refresh.statusCode(), refresh.body());
        assertEquals("refresh", hit[0], "应命中 POST refresh 路由");
        assertEquals("refresh", body(refresh).get("hit"));
        assertEquals("abc", body(refresh).get("sourceId"));
        assertEquals("abc", captured.get("sourceId"));

        // POST /api/v1/rules/sources/abc：与 DELETE 模板同形但 method 不匹配 → 404
        HttpResponse<String> postMismatch = send("POST", "/api/v1/rules/sources/abc");
        assertEquals(404, postMismatch.statusCode(), postMismatch.body());
        assertEquals("NOT_FOUND", body(postMismatch).get("code"));
    }

    // ===================== B2 负例：XFP 可信来源与末跳语义（直调 applySecurity） =====================

    /** 最小 HttpExchange 桩：可编程 remote 地址与请求头，捕获响应状态码。 */
    private static final class StubExchange extends com.sun.net.httpserver.HttpExchange {
        final com.sun.net.httpserver.Headers requestHeaders =
                new com.sun.net.httpserver.Headers();
        final com.sun.net.httpserver.Headers responseHeaders =
                new com.sun.net.httpserver.Headers();
        final java.net.InetSocketAddress remote;
        int status = -1;

        StubExchange(String remoteHost) {
            this.remote = new java.net.InetSocketAddress(remoteHost, 44321);
        }

        @Override public com.sun.net.httpserver.Headers getRequestHeaders() { return requestHeaders; }
        @Override public com.sun.net.httpserver.Headers getResponseHeaders() { return responseHeaders; }
        @Override public java.io.InputStream getRequestBody() { return java.io.InputStream.nullInputStream(); }
        @Override public java.io.OutputStream getResponseBody() { return java.io.OutputStream.nullOutputStream(); }
        @Override public void sendResponseHeaders(int rCode, long responseLength) { this.status = rCode; }
        @Override public java.net.InetSocketAddress getRemoteAddress() { return remote; }
        @Override public java.net.InetSocketAddress getLocalAddress() {
            return new java.net.InetSocketAddress("127.0.0.1", 8080);
        }
        @Override public String getProtocol() { return "HTTP/1.1"; }
        @Override public Object getAttribute(String name) { return null; }
        @Override public void setAttribute(String name, Object value) { }
        @Override public void setStreams(java.io.InputStream in, java.io.OutputStream out) { }
        @Override public com.sun.net.httpserver.HttpContext getHttpContext() { return null; }
        @Override public int getResponseCode() { return status; }
        @Override public void close() { }
        @Override public java.net.URI getRequestURI() { return java.net.URI.create("/"); }
        @Override public String getRequestMethod() { return "GET"; }
        @Override public com.sun.net.httpserver.HttpPrincipal getPrincipal() { return null; }
    }

    private static HttpRouter proxyModeRouter(java.util.List<String> trustedProxies) {
        HttpRouter router = new HttpRouter(null);
        router.securityPolicy(() -> false, () -> true, () -> false, () -> trustedProxies);
        return router;
    }

    // B2 负例：非回环远端伪造 X-Forwarded-Proto: https → 必须被忽略（400 HTTPS_REQUIRED）
    @Test
    void forgedXfpFromNonLoopbackSourceIgnored() throws Exception {
        HttpRouter router = proxyModeRouter(java.util.List.of());
        StubExchange forged = new StubExchange("10.9.8.7");
        forged.requestHeaders.add("X-Forwarded-Proto", "https");

        boolean allowed = router.applySecurity(forged);

        org.junit.jupiter.api.Assertions.assertFalse(allowed,
                "非回环直连伪造 XFP 必须被拒绝");
        assertEquals(400, forged.status, "必须返回 400 HTTPS_REQUIRED");
    }

    // B2 正向：命中 trustedProxies 白名单的非回环反代，其 XFP=https 被采信
    @Test
    void trustedProxyNonLoopbackXfpAccepted() throws Exception {
        HttpRouter router = proxyModeRouter(java.util.List.of("10.9.8.0/24"));
        StubExchange trusted = new StubExchange("10.9.8.7");
        trusted.requestHeaders.add("X-Forwarded-Proto", "https");

        boolean allowed = router.applySecurity(trusted);

        org.junit.jupiter.api.Assertions.assertTrue(allowed,
                "白名单内反代的 XFP=https 必须被采信");
    }

    // B2 负例：可信来源但多值头首值 https、末值 http → 按末跳拒绝（首值不得绕过）
    @Test
    void trustedSourceMultiValueXfpUsesLastHop() throws Exception {
        HttpRouter router = proxyModeRouter(java.util.List.of());
        StubExchange multi = new StubExchange("127.0.0.1");
        multi.requestHeaders.add("X-Forwarded-Proto", "https");
        multi.requestHeaders.add("X-Forwarded-Proto", "http");

        boolean allowed = router.applySecurity(multi);

        org.junit.jupiter.api.Assertions.assertFalse(allowed,
                "多值 XFP 必须取末跳，首值 https 不得绕过");
        assertEquals(400, multi.status);
    }

    // B2 负例：闸门 B —— insecureListenerReject=true 时一切请求 fail-closed 403
    @Test
    void insecureListenerRejectFailsClosed() throws Exception {
        HttpRouter router = new HttpRouter(null);
        router.securityPolicy(() -> false, () -> false, () -> true, java.util.List::of);
        StubExchange plain = new StubExchange("127.0.0.1");

        boolean allowed = router.applySecurity(plain);

        org.junit.jupiter.api.Assertions.assertFalse(allowed, "监听不安全态必须 fail-closed");
        assertEquals(403, plain.status, "必须返回 403 LISTENER_NOT_SECURE");
    }
}
