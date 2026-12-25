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
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 遥测上报器测试：真实 JDK HttpServer 桩同时提供
 * {@code /api/v1/telemetry}（授权版）与 {@code /api/v1/telemetry/anonymous}（社区版）。
 *
 * <p>验收口径：遥测默认开启，社区版匿名上报（上报体含 clientId 与 P50/P95/P99/P999 延迟分位），
 * 已绑定 Key 走认证端点；关闭遥测后社区版与授权版均零上报（不读取快照、不构造载荷、不发请求）；
 * 开关热生效；快照为空不上报；网络故障由 reportOnce 抛 IOException；start/close 幂等且并发安全。</p>
 */
public class TelemetryReporterTest {

    private static final String API_KEY = "yian1234567890abcd";

    @TempDir
    Path tempDir;

    private HttpServer server;
    private String baseUrl;
    private volatile int authenticatedStatus;
    private volatile int anonymousStatus;
    private volatile boolean stopped;

    private final AtomicInteger authenticatedCalls = new AtomicInteger();
    private final AtomicInteger anonymousCalls = new AtomicInteger();
    private final AtomicReference<String> authenticatedAuthorization = new AtomicReference<>();
    private final AtomicReference<String> authenticatedClientUuid = new AtomicReference<>();
    private final AtomicReference<String> authenticatedBody = new AtomicReference<>();
    private final AtomicReference<String> anonymousAuthorization = new AtomicReference<>();
    private final AtomicReference<String> anonymousMethod = new AtomicReference<>();
    private final AtomicReference<String> anonymousBody = new AtomicReference<>();

    @BeforeEach
    void setUp() throws Exception {
        authenticatedStatus = 200;
        anonymousStatus = 200;
        stopped = false;
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/api";
    }

    @AfterEach
    void tearDown() {
        stopServer();
    }

    private void stopServer() {
        if (server != null && !stopped) {
            stopped = true;
            server.stop(0);
        }
    }

    private void handle(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            if ("/api/v1/telemetry".equals(path)) {
                authenticatedCalls.incrementAndGet();
                authenticatedAuthorization.set(
                        exchange.getRequestHeaders().getFirst("Authorization"));
                authenticatedClientUuid.set(
                        exchange.getRequestHeaders().getFirst("X-Client-UUID"));
                authenticatedBody.set(new String(exchange.getRequestBody().readAllBytes(),
                        StandardCharsets.UTF_8));
                respond(exchange, authenticatedStatus, "{}");
                return;
            }
            if ("/api/v1/telemetry/anonymous".equals(path)) {
                anonymousCalls.incrementAndGet();
                anonymousMethod.set(exchange.getRequestMethod());
                anonymousAuthorization.set(
                        exchange.getRequestHeaders().getFirst("Authorization"));
                anonymousBody.set(new String(exchange.getRequestBody().readAllBytes(),
                        StandardCharsets.UTF_8));
                respond(exchange, anonymousStatus, "{}");
                return;
            }
            respond(exchange, 404, "{}");
        } finally {
            exchange.close();
        }
    }

    private static void respond(HttpExchange exchange, int status, String payload)
            throws IOException {
        byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private LicenseSettingsStore store() {
        return new LicenseSettingsStore(tempDir.resolve("data"));
    }

    private ClientIdentityStore identity() {
        return new ClientIdentityStore(tempDir.resolve("identity"));
    }

    private TelemetryReporter reporter(LicenseSettingsStore store,
                                       ClientIdentityStore identity,
                                       TelemetryReporter.Snapshot snapshot) {
        return new TelemetryReporter(new ApiLicenseClient(baseUrl), store, identity,
                () -> snapshot, "9.9.9");
    }

    private TelemetryReporter reporter(LicenseSettingsStore store,
                                       TelemetryReporter.Snapshot snapshot) {
        return reporter(store, identity(), snapshot);
    }

    private TelemetryReporter reporterWithoutIdentity(LicenseSettingsStore store,
                                                     TelemetryReporter.Snapshot snapshot) {
        return new TelemetryReporter(new ApiLicenseClient(baseUrl), store,
                () -> snapshot, "9.9.9");
    }

    private TelemetryReporter reporterWithUuid(LicenseSettingsStore store,
                                               InstanceUuidManager uuidManager,
                                               TelemetryReporter.Snapshot snapshot) {
        return new TelemetryReporter(new ApiLicenseClient(baseUrl), store, uuidManager,
                () -> snapshot, "9.9.9");
    }

    // Test scenario: 新装配（InstanceUuidManager）社区版走统一端点 /v1/telemetry，
    // 不带 Authorization，Header X-Client-UUID 与 Body uuidCode 为持久化设备码
    @Test
    void communityEditionWithUuidUsesUnifiedEndpoint() throws Exception {
        LicenseSettingsStore store = store();
        InstanceUuidManager uuidManager = new InstanceUuidManager(tempDir.resolve("instance"));
        String expected = uuidManager.uuidCode();

        reporterWithUuid(store, uuidManager,
                new TelemetryReporter.Snapshot(4L, 1L, 0.5d)).reportOnce();

        assertEquals(1, authenticatedCalls.get(), "合法设备码必须走 /v1/telemetry");
        assertEquals(0, anonymousCalls.get(), "不得走旧匿名端点");
        assertNull(authenticatedAuthorization.get(), "社区版不得携带 Authorization");
        assertEquals(expected, authenticatedClientUuid.get(), "必须携带 X-Client-UUID");

        JsonNode payload = JsonSupport.MAPPER.readTree(authenticatedBody.get());
        assertEquals(expected, payload.path("uuidCode").asText());
        assertEquals(4L, payload.path("queryTotal").asLong());
    }

    // Test scenario: 授权版携带设备码时同时发送 Bearer 与 X-Client-UUID
    @Test
    void boundEditionWithUuidSendsBearerAndDeviceHeader() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update(API_KEY, true));
        InstanceUuidManager uuidManager = new InstanceUuidManager(tempDir.resolve("instance"));

        reporterWithUuid(store, uuidManager,
                new TelemetryReporter.Snapshot(2L, 0L, 0.1d)).reportOnce();

        assertEquals(1, authenticatedCalls.get());
        assertEquals("Bearer " + API_KEY, authenticatedAuthorization.get());
        assertEquals(uuidManager.uuidCode(), authenticatedClientUuid.get());
        JsonNode payload = JsonSupport.MAPPER.readTree(authenticatedBody.get());
        assertEquals(uuidManager.uuidCode(), payload.path("uuidCode").asText());
        assertFalse(payload.has("clientId"), "授权版不写兼容 clientId");
    }

    // Test scenario: 社区版默认开启匿名遥测，匿名端点不带 Authorization，
    // 报文含持久化 clientId 与四个延迟分位
    @Test
    void communityEditionUploadsAnonymouslyByDefault() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.current().telemetryEnabled(), "社区版默认应开启遥测");
        assertFalse(store.current().hasApiKey(), "默认应处于社区版状态");
        ClientIdentityStore identity = identity();

        reporter(store, identity,
                new TelemetryReporter.Snapshot(7L, 3L, 1.25d, 1.5d, 2.5d, 3.5d, 4.5d))
                .reportOnce();

        assertEquals(1, anonymousCalls.get(), "社区版应匿名上报");
        assertEquals(0, authenticatedCalls.get(), "社区版不得走认证端点");
        assertEquals("POST", anonymousMethod.get());
        assertNull(anonymousAuthorization.get(), "匿名上报不得携带 Authorization");

        JsonNode payload = JsonSupport.MAPPER.readTree(anonymousBody.get());
        assertEquals(identity.clientId(), payload.path("clientId").asText(),
                "匿名上报必须携带持久化 clientId");
        assertEquals("9.9.9", payload.path("clientVersion").asText());
        assertEquals(7L, payload.path("queryTotal").asLong());
        assertEquals(3L, payload.path("blockedTotal").asLong());
        assertEquals(1.25d, payload.path("peakQps").asDouble());
        assertEquals(1.5d, payload.path("latencyP50Ms").asDouble());
        assertEquals(2.5d, payload.path("latencyP95Ms").asDouble());
        assertEquals(3.5d, payload.path("latencyP99Ms").asDouble());
        assertEquals(4.5d, payload.path("latencyP999Ms").asDouble());
        long uptime = payload.path("uptimeSeconds").asLong();
        assertTrue(uptime >= 0L && uptime < 3600L, "运行时长应为合理的秒级数值: " + uptime);
        assertTrue(payload.path("reportedAt").asLong() > 0L, "上报时间戳必须是正数");
    }

    // Test scenario: 社区版一键关闭后零上报（不读取快照、不构造载荷、不发请求）
    @Test
    void communityEditionSkipsUploadWhenTelemetryDisabled() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update("", false), "社区版可一键关闭遥测");

        reporter(store, new TelemetryReporter.Snapshot(1L, 1L, 0.1d)).reportOnce();

        assertEquals(0, anonymousCalls.get(), "社区版关闭后不得匿名上报");
        assertEquals(0, authenticatedCalls.get(), "社区版关闭后不得走认证端点");
        assertNull(anonymousBody.get(), "关闭态不得构造载荷");
    }

    // Test scenario: 已绑定 Key 且遥测关闭时两个端点都不发起请求
    @Test
    void boundEditionSkipsUploadWhenTelemetryDisabled() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update(API_KEY, false));

        reporter(store, new TelemetryReporter.Snapshot(1L, 2L, 3d)).reportOnce();

        assertEquals(0, authenticatedCalls.get());
        assertEquals(0, anonymousCalls.get());
        assertNull(authenticatedBody.get());
    }

    // Test scenario: 已绑定 Key 且开启时走认证端点，携带 Bearer 与全新延迟分位字段
    @Test
    void boundEditionUploadsToAuthenticatedEndpointWithLatency() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update(API_KEY, true));

        reporter(store,
                new TelemetryReporter.Snapshot(11L, 4L, 2.5d, 0.8d, 1.8d, 2.8d, 3.8d))
                .reportOnce();

        assertEquals(1, authenticatedCalls.get());
        assertEquals(0, anonymousCalls.get(), "授权版不得使用匿名端点");
        assertEquals("Bearer " + API_KEY, authenticatedAuthorization.get());

        JsonNode payload = JsonSupport.MAPPER.readTree(authenticatedBody.get());
        assertEquals("9.9.9", payload.path("clientVersion").asText());
        assertEquals(11L, payload.path("queryTotal").asLong());
        assertEquals(4L, payload.path("blockedTotal").asLong());
        assertEquals(2.5d, payload.path("peakQps").asDouble());
        assertEquals(0.8d, payload.path("latencyP50Ms").asDouble());
        assertEquals(1.8d, payload.path("latencyP95Ms").asDouble());
        assertEquals(2.8d, payload.path("latencyP99Ms").asDouble());
        assertEquals(3.8d, payload.path("latencyP999Ms").asDouble());
        assertFalse(payload.has("clientId"), "授权版报文不应包含匿名 clientId");
    }

    // Test scenario: 指标快照为 null 时跳过上报（社区版与授权版都不发请求）
    @Test
    void nullSnapshotSkipsUpload() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update(API_KEY, true));

        reporter(store, null).reportOnce();

        assertEquals(0, authenticatedCalls.get());
        assertEquals(0, anonymousCalls.get());
    }

    // Test scenario: 社区版立即上报返回匿名端点状态码
    @Test
    void reportNowReturnsAnonymousStatusForCommunityEdition() throws Exception {
        LicenseSettingsStore store = store();

        int status = reporter(store, new TelemetryReporter.Snapshot(5L, 2L, 0.5d)).reportNow();

        assertEquals(200, status);
        assertEquals(1, anonymousCalls.get());
        assertEquals(0, authenticatedCalls.get());
    }

    // Test scenario: 已绑定 Key 但遥测关闭时立即上报返回 0（未发起请求）
    @Test
    void reportNowReturnsZeroWhenBoundButTelemetryDisabled() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update(API_KEY, false));

        assertEquals(0, reporter(store, new TelemetryReporter.Snapshot(1L, 1L, 1d))
                .reportNow(), "遥测关闭时应返回 0");
        assertEquals(0, authenticatedCalls.get());
        assertEquals(0, anonymousCalls.get());
    }

    // Test scenario: 授权版 Key 失效（401）时自动降级匿名上报，结果标记 degraded 且携带 clientId
    @Test
    void boundEditionFallsBackToAnonymousWhenApiKeyRejected() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update(API_KEY, true));
        ClientIdentityStore identity = identity();
        authenticatedStatus = 401;
        anonymousStatus = 202;

        TelemetryReporter.ReportOutcome outcome = reporter(store, identity,
                new TelemetryReporter.Snapshot(9L, 2L, 1.5d, 0.5d, 1.5d, 2.5d, 3.5d))
                .reportNowDetailed();

        assertEquals(202, outcome.status());
        assertTrue(outcome.accepted(), "匿名端点 202 应判定为已接受");
        assertTrue(outcome.anonymous(), "降级后必须走匿名端点");
        assertTrue(outcome.degraded(), "Key 失效必须标记为降级");
        assertEquals(1, authenticatedCalls.get(), "应先尝试授权端点");
        assertEquals(1, anonymousCalls.get(), "授权端点 401 后必须匿名重试一次");
        assertNull(anonymousAuthorization.get(), "匿名降级不得携带 Authorization");

        JsonNode payload = JsonSupport.MAPPER.readTree(anonymousBody.get());
        assertEquals(identity.clientId(), payload.path("clientId").asText(),
                "匿名降级必须携带持久化 clientId");
        assertEquals(9L, payload.path("queryTotal").asLong());
    }

    // Test scenario: 403 与 401 同样触发匿名降级（WAF/权限网关拒绝也属于凭据不可用）
    @Test
    void boundEditionFallsBackToAnonymousOnForbidden() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update(API_KEY, true));
        authenticatedStatus = 403;

        TelemetryReporter.ReportOutcome outcome = reporter(store,
                new TelemetryReporter.Snapshot(1L, 0L, 0.1d)).reportNowDetailed();

        assertEquals(200, outcome.status());
        assertTrue(outcome.degraded());
        assertEquals(1, anonymousCalls.get());
    }

    // Test scenario: 匿名降级也失败时如实返回匿名状态码，且仍标记 degraded（由上层映射 502）
    @Test
    void boundEditionReportsAnonymousFailureAfterDegrade() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update(API_KEY, true));
        authenticatedStatus = 401;
        anonymousStatus = 500;

        TelemetryReporter.ReportOutcome outcome = reporter(store,
                new TelemetryReporter.Snapshot(1L, 0L, 0.1d)).reportNowDetailed();

        assertEquals(500, outcome.status());
        assertFalse(outcome.accepted(), "匿名端点 500 不应判定为已接受");
        assertTrue(outcome.degraded());
        assertEquals(1, anonymousCalls.get());
    }

    // Test scenario: 网络故障（非 401/403）不触发降级，原样抛出 IOException
    @Test
    void networkFailureDoesNotDegradeToAnonymous() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update(API_KEY, true));
        TelemetryReporter reporter = reporter(store,
                new TelemetryReporter.Snapshot(1L, 0L, 0d));
        stopServer();

        assertThrows(IOException.class, reporter::reportNowDetailed);
        assertEquals(0, anonymousCalls.get(), "网络故障不得误判为 Key 失效而降级");
    }

    // Test scenario: 匿名端点返回非 2xx 时只记告警，不向调用方抛异常
    @Test
    void anonymousNon2xxResponseIsNonFatal() throws Exception {
        LicenseSettingsStore store = store();
        anonymousStatus = 503;

        reporter(store, new TelemetryReporter.Snapshot(1L, 0L, 0d)).reportOnce();

        assertEquals(1, anonymousCalls.get());
        assertEquals(0, authenticatedCalls.get());
    }

    // Test scenario: 兼容构造（无 ClientIdentityStore）在社区版下用空串 clientId 匿名上报
    @Test
    void legacyConstructorSendsEmptyClientIdForCommunity() throws Exception {
        LicenseSettingsStore store = store();

        reporterWithoutIdentity(store, new TelemetryReporter.Snapshot(2L, 0L, 0.5d)).reportOnce();

        assertEquals(1, anonymousCalls.get());
        assertEquals(0, authenticatedCalls.get());
        JsonNode payload = JsonSupport.MAPPER.readTree(anonymousBody.get());
        assertEquals("", payload.path("clientId").asText(),
                "无匿名标识时 clientId 应为空串");
    }

    // Test scenario: start 幂等、close 可重复调用，首轮上报延迟一个周期不立即发请求
    @Test
    void startAndCloseAreIdempotent() throws Exception {
        LicenseSettingsStore store = store();
        TelemetryReporter reporter = reporter(store, new TelemetryReporter.Snapshot(1L, 0L, 0d));

        reporter.start();
        assertTrue(reporter.isStarted(), "start 后应标记为已启动");
        reporter.start();
        reporter.close();
        assertFalse(reporter.isStarted(), "close 后应清除调度器引用");
        reporter.close();

        assertEquals(0, anonymousCalls.get(), "首次上报应延迟 15 分钟，不会立即发出");
        assertEquals(0, authenticatedCalls.get());
    }

    // Test scenario: 多线程并发 start 只创建一个调度器，close 后状态一致
    @Test
    void concurrentStartIsIdempotent() throws Exception {
        LicenseSettingsStore store = store();
        TelemetryReporter reporter = reporter(store, new TelemetryReporter.Snapshot(1L, 0L, 0d));
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int i = 0; i < 32; i++) {
                futures.add(pool.submit(reporter::start));
            }
            for (Future<?> future : futures) {
                future.get(5, TimeUnit.SECONDS);
            }
            assertTrue(reporter.isStarted());
        } finally {
            pool.shutdownNow();
            reporter.close();
        }
        assertFalse(reporter.isStarted());
        assertEquals(0, anonymousCalls.get(), "调度器首次上报延迟 15 分钟，不应立即发请求");
        assertEquals(0, authenticatedCalls.get());
    }

    // Test scenario: 授权服务器不可达时 reportOnce 向调用方抛 IOException（由周期任务兜底吞掉）
    @Test
    void clientFailureIsSurfacedByReportOnce() throws Exception {
        LicenseSettingsStore store = store();
        assertTrue(store.update(API_KEY, true));
        TelemetryReporter reporter = reporter(store, new TelemetryReporter.Snapshot(1L, 0L, 0d));
        stopServer();

        assertThrows(IOException.class, reporter::reportOnce);
        assertEquals(0, authenticatedCalls.get());
        assertEquals(0, anonymousCalls.get());
    }

    // Test scenario: 社区版服务器不可达时同样向调用方抛 IOException
    @Test
    void anonymousClientFailureIsSurfacedByReportOnce() throws Exception {
        LicenseSettingsStore store = store();
        TelemetryReporter reporter = reporter(store, new TelemetryReporter.Snapshot(1L, 0L, 0d));
        stopServer();

        assertThrows(IOException.class, reporter::reportOnce);
        assertEquals(0, anonymousCalls.get());
    }

    // Test scenario: 关闭态 start 不创建调度线程；热生效开启/关闭无需重启
    @Test
    void applySettingsTogglesSchedulerHotWithoutRestart() throws Exception {
        LicenseSettingsStore store = store();
        TelemetryReporter reporter = reporter(store, new TelemetryReporter.Snapshot(1L, 0L, 0d));

        assertTrue(store.update("", false));
        reporter.start();
        assertFalse(reporter.isStarted(), "关闭态不得启动周期调度器");

        assertTrue(store.update("", true));
        reporter.applySettings();
        assertTrue(reporter.isStarted(), "热开启应立即启动周期调度器");

        assertTrue(store.update("", false));
        reporter.applySettings();
        assertFalse(reporter.isStarted(), "热关闭应立即撤销周期调度器");

        assertEquals(0, anonymousCalls.get(), "首次上报延迟 15 分钟，不应发出");
        assertEquals(0, authenticatedCalls.get());
    }
}