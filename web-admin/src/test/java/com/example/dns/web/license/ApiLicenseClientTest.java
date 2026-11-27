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

package com.example.dns.web.license;

import com.example.dns.web.http.JsonSupport;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 官方 API-Server 客户端测试：真实 JDK HttpServer 桩，覆盖解析、鉴权头、
 * 非 200 分流、认证/匿名遥测请求体（含 P50-P999 与负值裁剪）、基础地址归一化。
 */
public class ApiLicenseClientTest {

    private static final String LICENSE_JSON = """
            {"username":"u","tier":"PRO","startAtMs":1,"expiresAtMs":2,"status":"ACTIVE"}
            """;
    private static final String CATALOG_JSON = """
            {"sources":[{"id":"alpha","name":"广告拦截","description":"desc","requiredTier":"FREE",
            "listType":"BLACK","ruleCount":12,"version":"v1","updatedAt":"2026-01-01T00:00:00Z",
            "downloadUrl":"https://download.example/alpha.txt"}]}
            """;

    private HttpServer server;
    private String baseUrl;

    private volatile int licenseStatus;
    private volatile String licenseBody;
    private volatile int catalogStatus;
    private volatile String catalogBody;
    private volatile int telemetryStatus;

    private final AtomicInteger licenseCalls = new AtomicInteger();
    private final AtomicInteger catalogCalls = new AtomicInteger();
    private final AtomicInteger telemetryCalls = new AtomicInteger();
    private final AtomicInteger anonymousCalls = new AtomicInteger();
    private final AtomicReference<String> licenseAuthorization = new AtomicReference<>();
    private final AtomicReference<String> telemetryAuthorization = new AtomicReference<>();
    private final AtomicReference<String> telemetryContentType = new AtomicReference<>();
    private final AtomicReference<String> telemetryClientUuid = new AtomicReference<>();
    private final AtomicReference<String> telemetryBody = new AtomicReference<>();
    private final AtomicReference<String> anonymousMethod = new AtomicReference<>();
    private final AtomicReference<String> anonymousAuthorization = new AtomicReference<>();
    private final AtomicReference<String> anonymousContentType = new AtomicReference<>();
    private final AtomicReference<String> anonymousClientUuid = new AtomicReference<>();
    private final AtomicReference<String> anonymousBody = new AtomicReference<>();

    @BeforeEach
    void setUp() throws Exception {
        licenseStatus = 200;
        licenseBody = LICENSE_JSON;
        catalogStatus = 200;
        catalogBody = CATALOG_JSON;
        telemetryStatus = 200;

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/api";
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    private void handle(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            switch (path) {
                case "/api/v1/license" -> {
                    licenseCalls.incrementAndGet();
                    licenseAuthorization.set(
                            exchange.getRequestHeaders().getFirst("Authorization"));
                    respond(exchange, licenseStatus, licenseBody);
                }
                case "/api/v1/catalog" -> {
                    catalogCalls.incrementAndGet();
                    respond(exchange, catalogStatus, catalogBody);
                }
                case "/api/v1/telemetry" -> {
                    telemetryCalls.incrementAndGet();
                    telemetryAuthorization.set(
                            exchange.getRequestHeaders().getFirst("Authorization"));
                    telemetryContentType.set(
                            exchange.getRequestHeaders().getFirst("Content-Type"));
                    telemetryClientUuid.set(
                            exchange.getRequestHeaders().getFirst("X-Client-UUID"));
                    telemetryBody.set(new String(exchange.getRequestBody().readAllBytes(),
                            StandardCharsets.UTF_8));
                    respond(exchange, telemetryStatus, "{}");
                }
                case "/api/v1/telemetry/anonymous" -> {
                    anonymousCalls.incrementAndGet();
                    anonymousMethod.set(exchange.getRequestMethod());
                    anonymousAuthorization.set(
                            exchange.getRequestHeaders().getFirst("Authorization"));
                    anonymousContentType.set(
                            exchange.getRequestHeaders().getFirst("Content-Type"));
                    anonymousClientUuid.set(
                            exchange.getRequestHeaders().getFirst("X-Client-UUID"));
                    anonymousBody.set(new String(exchange.getRequestBody().readAllBytes(),
                            StandardCharsets.UTF_8));
                    respond(exchange, telemetryStatus, "{}");
                }
                default -> respond(exchange, 404, "{\"code\":\"NOT_FOUND\"}");
            }
        } finally {
            exchange.close();
        }
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private ApiLicenseClient client() {
        return new ApiLicenseClient(baseUrl);
    }

    // Test scenario: 200 响应解析出完整授权信息（用户名/层级/起止时间/状态）
    @Test
    void fetchLicenseParsesAllFields() throws Exception {
        ApiLicenseClient.ApiResult<LicenseInfo> result = client().fetchLicense("key-1");

        assertTrue(result.ok());
        assertEquals(200, result.status());
        assertEquals("u", result.value().username());
        assertEquals("PRO", result.value().tier());
        assertEquals(1L, result.value().startAtMs());
        assertEquals(2L, result.value().expiresAtMs());
        assertEquals("ACTIVE", result.value().status());
        assertEquals("Bearer key-1", licenseAuthorization.get(), "API Key 必须走 Bearer 头");
    }

    // Test scenario: 响应缺少 startAtMs / expiresAtMs 时解析为 null 而非 0
    @Test
    void fetchLicenseKeepsMissingTimestampsAsNull() throws Exception {
        licenseBody = "{\"username\":\"u\",\"tier\":\"FREE\",\"status\":\"ACTIVE\"}";

        LicenseInfo info = client().fetchLicense("key-1").value();

        assertNotNull(info);
        assertEquals("FREE", info.tier());
        assertNull(info.startAtMs());
        assertNull(info.expiresAtMs());
    }

    // Test scenario: 401 表示凭据无效，不解析响应体并返回空值
    @Test
    void fetchLicense401ReturnsNoValue() throws Exception {
        licenseStatus = 401;
        licenseBody = "{\"code\":\"UNAUTHORIZED\"}";

        ApiLicenseClient.ApiResult<LicenseInfo> result = client().fetchLicense("bad-key");

        assertEquals(401, result.status());
        assertFalse(result.ok());
        assertNull(result.value());
    }

    // Test scenario: 200 但响应体不是合法 JSON 时抛出 IOException（由调用方按不可达处理）
    @Test
    void fetchLicenseMalformedBodyThrowsIOException() {
        licenseBody = "not-json";

        assertThrows(IOException.class, () -> client().fetchLicense("key-1"));
    }

    // Test scenario: 目录 200 响应解析全部元数据字段
    @Test
    void fetchCatalogParsesSourceMetadata() throws Exception {
        ApiLicenseClient.ApiResult<List<CatalogSource>> result = client().fetchCatalog("key-1");

        assertTrue(result.ok());
        assertEquals(1, result.value().size());
        CatalogSource source = result.value().get(0);
        assertEquals("alpha", source.id());
        assertEquals("广告拦截", source.name());
        assertEquals("desc", source.description());
        assertEquals("FREE", source.requiredTier());
        assertEquals("BLACK", source.listType());
        assertEquals(12, source.ruleCount());
        assertEquals("v1", source.version());
        assertEquals("2026-01-01T00:00:00Z", source.updatedAt());
        assertEquals("https://download.example/alpha.txt", source.downloadUrl());
        assertEquals(1, catalogCalls.get());
    }

    // Test scenario: sources 不是数组（结构异常）时返回空列表而非抛异常
    @Test
    void fetchCatalogWithNonArraySourcesYieldsEmptyList() throws Exception {
        catalogBody = "{\"sources\":{\"id\":\"alpha\"}}";

        ApiLicenseClient.ApiResult<List<CatalogSource>> result = client().fetchCatalog("key-1");

        assertEquals(200, result.status());
        assertTrue(result.value().isEmpty(), "非数组 sources 应安全降级为空列表");
    }

    // Test scenario: 目录 401 时返回空列表，调用方保留本地快照
    @Test
    void fetchCatalog401YieldsEmptyList() throws Exception {
        catalogStatus = 401;
        catalogBody = "{\"code\":\"UNAUTHORIZED\"}";

        ApiLicenseClient.ApiResult<List<CatalogSource>> result = client().fetchCatalog("bad-key");

        assertEquals(401, result.status());
        assertFalse(result.ok());
        assertTrue(result.value().isEmpty());
    }

    // Test scenario: 认证遥测上报携带 Bearer 与 JSON 体，负值/空版本被裁剪为最小合法值
    @Test
    void reportTelemetrySendsMinimalPayloadAndClampsNegativeValues() throws Exception {
        int status = client().reportTelemetry("key-1", null, -5L, -1L, -2L, -0.5d);

        assertEquals(200, status);
        assertEquals(1, telemetryCalls.get());
        assertEquals("Bearer key-1", telemetryAuthorization.get());
        assertTrue(telemetryContentType.get().startsWith("application/json"),
                telemetryContentType.get());

        JsonNode payload = JsonSupport.MAPPER.readTree(telemetryBody.get());
        assertEquals("", payload.path("clientVersion").asText(),
                "null 版本应上报空串");
        assertEquals(0L, payload.path("uptimeSeconds").asLong());
        assertEquals(0L, payload.path("queryTotal").asLong());
        assertEquals(0L, payload.path("blockedTotal").asLong());
        assertEquals(0d, payload.path("peakQps").asDouble());
        assertTrue(payload.hasNonNull("reportedAt"), "上报时间戳必须存在");
    }

    // Test scenario: 认证遥测 10 参重载完整透传 P50/P95/P99/P999 延迟分位
    @Test
    void reportTelemetrySendsLatencyPercentiles() throws Exception {
        int status = client().reportTelemetry("key-1", "9.9.9", 6L, 1000L, 250L, 88.5d,
                0.51d, 1.52d, 2.53d, 3.54d);

        assertEquals(200, status);
        assertEquals("Bearer key-1", telemetryAuthorization.get());
        JsonNode payload = JsonSupport.MAPPER.readTree(telemetryBody.get());
        assertEquals("9.9.9", payload.path("clientVersion").asText());
        assertEquals(6L, payload.path("uptimeSeconds").asLong());
        assertEquals(1000L, payload.path("queryTotal").asLong());
        assertEquals(250L, payload.path("blockedTotal").asLong());
        assertEquals(88.5d, payload.path("peakQps").asDouble());
        assertEquals(0.51d, payload.path("latencyP50Ms").asDouble());
        assertEquals(1.52d, payload.path("latencyP95Ms").asDouble());
        assertEquals(2.53d, payload.path("latencyP99Ms").asDouble());
        assertEquals(3.54d, payload.path("latencyP999Ms").asDouble());
    }

    // Test scenario: 遥测报文包含客户端 JDK 版本（用户详情页展示用）
    @Test
    void reportTelemetryIncludesJavaVersion() throws Exception {
        client().reportTelemetry("key-1", "1.1.0-Beta1", 1L, 2L, 3L, 4.0d);

        JsonNode payload = JsonSupport.MAPPER.readTree(telemetryBody.get());
        String expected = System.getProperty("java.version", "");
        assertEquals(expected, payload.path("javaVersion").asText(),
                "javaVersion 应为客户端 JVM 实际版本");
    }

    // Test scenario: 社区版匿名上报使用 /v1/telemetry/anonymous，POST 且不带 Authorization，
    // 报文含 clientId 与全部延迟分位
    @Test
    void reportAnonymousTelemetryPostsWithoutAuthorization() throws Exception {
        int status = client().reportAnonymousTelemetry("client-uuid-1", "1.1.0-Beta1", 5L,
                100L, 20L, 12.5d, 1.1d, 2.2d, 3.3d, 4.4d);

        assertEquals(200, status);
        assertEquals(1, anonymousCalls.get(), "必须命中匿名端点");
        assertEquals(0, telemetryCalls.get(), "不得命中认证端点");
        assertEquals("POST", anonymousMethod.get());
        assertNull(anonymousAuthorization.get(), "匿名上报不得携带 Authorization");
        assertTrue(anonymousContentType.get().startsWith("application/json"),
                anonymousContentType.get());

        JsonNode payload = JsonSupport.MAPPER.readTree(anonymousBody.get());
        assertEquals("client-uuid-1", payload.path("clientId").asText());
        assertEquals("1.1.0-Beta1", payload.path("clientVersion").asText());
        assertEquals(5L, payload.path("uptimeSeconds").asLong());
        assertEquals(100L, payload.path("queryTotal").asLong());
        assertEquals(20L, payload.path("blockedTotal").asLong());
        assertEquals(12.5d, payload.path("peakQps").asDouble());
        assertEquals(1.1d, payload.path("latencyP50Ms").asDouble());
        assertEquals(2.2d, payload.path("latencyP95Ms").asDouble());
        assertEquals(3.3d, payload.path("latencyP99Ms").asDouble());
        assertEquals(4.4d, payload.path("latencyP999Ms").asDouble());
        assertTrue(payload.path("reportedAt").asLong() > 0L);
    }

    // Test scenario: 匿名上报裁剪负值，null clientId / clientVersion 降级为空串
    @Test
    void reportAnonymousTelemetryClampsNegativeValuesAndNullClientId() throws Exception {
        int status = client().reportAnonymousTelemetry(null, null, -1L, -2L, -3L, -4d,
                -5d, -6d, -7d, -8d);

        assertEquals(200, status);
        JsonNode payload = JsonSupport.MAPPER.readTree(anonymousBody.get());
        assertEquals("", payload.path("clientId").asText(), "null clientId 应上报空串");
        assertEquals("", payload.path("clientVersion").asText());
        assertEquals(0L, payload.path("uptimeSeconds").asLong());
        assertEquals(0L, payload.path("queryTotal").asLong());
        assertEquals(0L, payload.path("blockedTotal").asLong());
        assertEquals(0d, payload.path("peakQps").asDouble());
        assertEquals(0d, payload.path("latencyP50Ms").asDouble());
        assertEquals(0d, payload.path("latencyP95Ms").asDouble());
        assertEquals(0d, payload.path("latencyP99Ms").asDouble());
        assertEquals(0d, payload.path("latencyP999Ms").asDouble());
    }

    // Test scenario: 合法 32 位设备码走统一端点 /v1/telemetry（无 Authorization），
    // Header X-Client-UUID 与 Body uuidCode 同时携带，兼容字段 clientId 同值
    @Test
    void reportAnonymousTelemetryWithUuidCodeUsesUnifiedEndpoint() throws Exception {
        String uuid = "550e8400e29b41d4a716446655440000";

        int status = client().reportAnonymousTelemetry(uuid, "1.1.0-Beta3", 9L,
                300L, 40L, 21.5d, 0.9d, 1.9d, 2.9d, 3.9d);

        assertEquals(200, status);
        assertEquals(1, telemetryCalls.get(), "合法设备码必须走 /v1/telemetry");
        assertEquals(0, anonymousCalls.get(), "不得回退旧匿名端点");
        assertNull(telemetryAuthorization.get(), "社区版不得携带 Authorization");
        assertEquals(uuid, telemetryClientUuid.get(), "必须携带 X-Client-UUID 请求头");

        JsonNode payload = JsonSupport.MAPPER.readTree(telemetryBody.get());
        assertEquals(uuid, payload.path("uuidCode").asText());
        assertEquals(uuid, payload.path("clientId").asText(), "兼容旧服务端双写 clientId");
        assertEquals(300L, payload.path("queryTotal").asLong());
        assertEquals(3.9d, payload.path("latencyP999Ms").asDouble());
    }

    // Test scenario: 授权版携带设备码时同时发送 Bearer 与 X-Client-UUID，Body 含 uuidCode
    @Test
    void reportTelemetryWithUuidCodeSendsHeaderAndPayload() throws Exception {
        String uuid = "0123456789abcdef0123456789abcdef";

        int status = client().reportTelemetry("key-9", uuid, "1.1.0-Beta3", 1L, 2L, 3L, 4d,
                0d, 0d, 0d, 0d);

        assertEquals(200, status);
        assertEquals("Bearer key-9", telemetryAuthorization.get());
        assertEquals(uuid, telemetryClientUuid.get());
        JsonNode payload = JsonSupport.MAPPER.readTree(telemetryBody.get());
        assertEquals(uuid, payload.path("uuidCode").asText());
        assertFalse(payload.has("clientId"), "授权版不写兼容 clientId");
    }

    // Test scenario: 匿名端点非 2xx 状态码原样返回给调用方
    @Test
    void reportAnonymousTelemetryReturnsNon2xxStatus() throws Exception {
        telemetryStatus = 429;

        assertEquals(429, client().reportAnonymousTelemetry("client-1", "9.9.9", 1L, 2L, 3L, 4d,
                0d, 0d, 0d, 0d));
    }

    // Test scenario: 未配置 Key（null/空白）时不发送 Authorization 头
    @Test
    void requestsWithoutKeyOmitAuthorizationHeader() throws Exception {
        client().fetchLicense(null);
        assertNull(licenseAuthorization.get(), "null Key 不应发送鉴权头");

        client().fetchLicense("   ");
        assertNull(licenseAuthorization.get(), "空白 Key 不应发送鉴权头");
        assertEquals(2, licenseCalls.get());
    }

    // Test scenario: 认证遥测非 2xx 状态码原样返回给调用方
    @Test
    void reportTelemetryReturnsNon2xxStatus() throws Exception {
        telemetryStatus = 500;

        assertEquals(500, client().reportTelemetry("key-1", "9.9.9", 1L, 2L, 3L, 4.0d));
    }

    // Test scenario: 基础地址归一化——去尾斜杠、null 降级为空串
    @Test
    void normalizesBaseUrl() {
        assertEquals("http://127.0.0.1:8080/api",
                new ApiLicenseClient("http://127.0.0.1:8080/api///").baseUrl());
        assertEquals("", new ApiLicenseClient(null).baseUrl());
        assertEquals("", new ApiLicenseClient("   ").baseUrl());
    }
}