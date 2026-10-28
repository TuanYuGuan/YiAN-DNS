package com.example.dns.web;

import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogConfig;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.web.http.JsonSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebAdminServerTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private HttpClient client;
    private String baseUrl;
    private String token;

    @BeforeEach
    void setUp() throws Exception {
        DnsConfigManager configManager = DnsConfigManager.fromFiles();
        configManager.load();
        QueryLogService queryLog = QueryLogService.create(QueryLogConfig.defaults());
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .queryLog(queryLog)
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .build();
        server.start();
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
        token = login("admin", "admin");
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
        }
    }

    private String login(String user, String password) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", user, "password", password)),
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            return null;
        }
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        Object issued = body.get("token");
        assertNotNull(issued, "login 响应应包含 token");
        return issued.toString();
    }

    private HttpResponse<String> get(String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String path, String jsonBody) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .method(method, HttpRequest.BodyPublishers.ofString(
                        jsonBody == null ? "" : jsonBody, StandardCharsets.UTF_8))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void protectedEndpointsRejectRequestsWithoutToken() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/status"))
                .GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(401, response.statusCode());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals("UNAUTHORIZED", body.get("code"));
    }

    @Test
    void loginWithWrongPasswordReturns401() throws Exception {
        assertNull(login("admin", "wrong-password"));
    }

    @Test
    void statusEndpointReturnsDnsAndWebPortsSeparately() throws Exception {
        HttpResponse<String> response = get("/api/status");
        assertEquals(200, response.statusCode());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertNotNull(body.get("dnsUdpPort"), "状态应包含 DNS 监听端口");
        assertNotNull(body.get("webPort"), "状态应包含 Web 管理端口（与 DNS 端口分离）");
        assertNotNull(body.get("uptimeSeconds"));
        assertNotNull(body.get("cacheSize"), "状态应包含缓存实际条目数（随解析变化）");
        assertTrue(((Number) body.get("webPort")).intValue() > 0);
    }

    @Test
    void queriesAndStatsEndpointsReturnJson() throws Exception {
        assertEquals(200, get("/api/queries?limit=5").statusCode());
        assertEquals(200, get("/api/stats?topN=3").statusCode());
    }

    @Test
    void metricsAndPluginsEndpointsReturnJson() throws Exception {
        HttpResponse<String> metrics = get("/api/metrics");
        assertEquals(200, metrics.statusCode());
        HttpResponse<String> plugins = get("/api/plugins");
        assertEquals(200, plugins.statusCode());
        Map<?, ?> pluginsBody = JsonSupport.read(
                new ByteArrayInputStream(plugins.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertTrue(pluginsBody.containsKey("plugins"));
    }

    @Test
    void configGetReturnsTreeAndPutAppliesValidPatchAtomically() throws Exception {
        HttpResponse<String> before = get("/api/config");
        assertEquals(200, before.statusCode());

        HttpResponse<String> applied = send("PUT", "/api/config", "{\"cache\":{\"maxEntries\":2048}}");
        assertEquals(200, applied.statusCode());
        Map<?, ?> appliedBody = JsonSupport.read(
                new ByteArrayInputStream(applied.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals(Boolean.TRUE, appliedBody.get("applied"));
        @SuppressWarnings("unchecked")
        Map<String, Object> config = (Map<String, Object>) appliedBody.get("config");
        @SuppressWarnings("unchecked")
        Map<String, Object> cache = (Map<String, Object>) config.get("cache");
        assertEquals(2048, cache.get("maxEntries"));
    }

    @Test
    void invalidConfigPatchIsRejectedAndCurrentConfigUnchanged() throws Exception {
        Map<String, Object> before = JsonSupport.read(
                new ByteArrayInputStream(get("/api/config").body().getBytes(StandardCharsets.UTF_8)), Map.class);
        @SuppressWarnings("unchecked")
        int originalUdpPort = ((Number) ((Map<String, Object>) before.get("server"))
                .get("udpPort")).intValue();

        HttpResponse<String> rejected = send("PUT", "/api/config", "{\"server\":{\"udpPort\":99999}}");
        assertEquals(400, rejected.statusCode());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(rejected.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals(Boolean.FALSE, body.get("applied"));
        assertFalse(((List<?>) body.get("errors")).isEmpty(), "非法 patch 应携带字段级错误");

        Map<String, Object> after = JsonSupport.read(
                new ByteArrayInputStream(get("/api/config").body().getBytes(StandardCharsets.UTF_8)), Map.class);
        @SuppressWarnings("unchecked")
        int currentUdpPort = ((Number) ((Map<String, Object>) after.get("server"))
                .get("udpPort")).intValue();
        assertEquals(originalUdpPort, currentUdpPort, "校验失败后配置应保持不变");
    }

    @Test
    void addRulePersistsAndReportsCounts() throws Exception {
        HttpResponse<String> response = send("POST", "/api/rules",
                "{\"content\":\"||example-ads.test^\",\"group\":\"blocklist\"}");
        assertEquals(200, response.statusCode());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals(Boolean.TRUE, body.get("accepted"));
        assertEquals(1, body.get("addedRules"));
        assertEquals(1, server.ruleService().blockRules().size());
    }

    @Test
    void addRuleWithBlankContentReturns400() throws Exception {
        HttpResponse<String> response = send("POST", "/api/rules",
                "{\"content\":\"\",\"group\":\"blocklist\"}");
        assertEquals(400, response.statusCode());
    }

    @Test
    void meReturnsUsernameAndLogoutInvalidatesToken() throws Exception {
        HttpResponse<String> me = get("/api/auth/me");
        assertEquals(200, me.statusCode());
        Map<?, ?> meBody = JsonSupport.read(
                new ByteArrayInputStream(me.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals("admin", meBody.get("username"));

        HttpResponse<String> logout = send("POST", "/api/auth/logout", null);
        assertEquals(200, logout.statusCode());

        HttpResponse<String> afterLogout = get("/api/auth/me");
        assertEquals(401, afterLogout.statusCode());
    }

    @Test
    void dashboardServesHtml() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/"))
                .GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue("Content-Type").orElse("").startsWith("text/html"));
        assertTrue(response.body().contains("<!DOCTYPE html>"));
    }

    @Test
    void bundledAssetsServedWithoutAuth() throws Exception {
        Path assetsDir = Path.of("src", "main", "resources", "static", "assets");
        String fileName;
        try (var stream = java.nio.file.Files.list(assetsDir)) {
            fileName = stream.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith(".js"))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("static/assets 下应有构建产物 js"));
        }
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/assets/" + fileName))
                .GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue("Content-Type").orElse("")
                .startsWith("application/javascript"));
        assertFalse(response.body().isEmpty());
    }

    @Test
    void unknownOrUnsafeAssetPathsReturn404() throws Exception {
        HttpRequest missing = HttpRequest.newBuilder(URI.create(baseUrl + "/assets/no-such.js"))
                .GET().build();
        assertEquals(404, client.send(missing, HttpResponse.BodyHandlers.ofString()).statusCode());

        HttpRequest traversal = HttpRequest.newBuilder(URI.create(baseUrl + "/assets/../index.html"))
                .GET().build();
        assertEquals(404, client.send(traversal, HttpResponse.BodyHandlers.ofString()).statusCode());
    }
}