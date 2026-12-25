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
import com.example.dns.web.license.ApiSourceView;
import com.example.dns.web.license.CatalogSource;
import com.example.dns.web.license.ClientIdentityStore;
import com.example.dns.web.license.LicenseSettingsStore;
import com.example.dns.web.license.TelemetryReporter;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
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
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 授权与源拦截列表 API 测试：真实 HttpServer（端口 0）驱动 HttpRouter + Bearer 会话，
 * 授权服务器用本地 JDK HttpServer 桩，规则下载用离线假实现。
 *
 * <p>覆盖：状态查询（未绑定/已绑定/401/5xx/不可达）、Key 保存与清除、分级版本名、
 * 目录拉取与本地状态合并、401 保留本地快照、遥测默认开启/一键关闭热生效、
 * 首次登录告知状态、立即上报（匿名/授权/关闭/拒绝/不可达/未装配）与鉴权闸门。</p>
 */
public class LicenseControllerTest {

    private static final String KEY = "yian1234567890abcd";
    private static final String MASKED = "yian********abcd";
    private static final String RULES = "ads.example\ntracker.example\n";

    @TempDir
    Path tempDir;

    private StubApi stub;
    private LicenseSettingsStore store;
    private ApiRuleSourceManager manager;
    private ApiLicenseClient client;
    private ClientIdentityStore identity;
    private TelemetryReporter reporter;
    private HttpServer server;
    private HttpClient http;
    private String baseUrl;
    private String token;

    private final AtomicInteger downloads = new AtomicInteger();
    private volatile IOException downloadFailure;
    private volatile boolean interruptDownload;

    @BeforeEach
    void setUp() throws Exception {
        stub = new StubApi();
        store = new LicenseSettingsStore(tempDir.resolve("data"));
        manager = ApiRuleSourceManager.open(tempDir.resolve("rules"), this::download);
        client = new ApiLicenseClient(stub.baseUrl());
        identity = new ClientIdentityStore(tempDir.resolve("identity"));
        reporter = new TelemetryReporter(client, store, identity,
                () -> new TelemetryReporter.Snapshot(100L, 20L, 9.5d, 1.0d, 2.0d, 3.0d, 4.0d),
                "1.1.0-Beta1");

        AuthService auth = new AuthService("admin", "admin");
        HttpRouter router = new HttpRouter(auth);
        new LicenseController(store, client, manager, reporter).register(router);

        server = startServer(router);
        baseUrl = baseUrlOf(server);

        token = auth.login("admin", "admin").token();
        assertNotNull(token, "登录应签发 token");
        http = HttpClient.newHttpClient();
    }

    @AfterEach
    void tearDown() {
        if (manager != null) {
            manager.close();
        }
        if (reporter != null) {
            reporter.close();
            reporter = null;
        }
        if (server != null) {
            server.stop(0);
        }
        if (stub != null) {
            stub.close();
        }
    }

    // Test scenario: 已绑定 Key 但写盘失败（数据目录被普通文件占用）时返回 500 PERSIST_FAILED，
    // 且内存快照保持旧值（不产生假成功、不丢失已绑定 Key）
    @Test
    void persistFailureReturns500() throws Exception {
        Path dataDir = tempDir.resolve("broken-data");
        LicenseSettingsStore brokenStore = new LicenseSettingsStore(dataDir);
        assertTrue(brokenStore.update(KEY, false), "准备阶段需先成功绑定 Key");
        Files.delete(dataDir.resolve("license.json"));
        Files.delete(dataDir);
        Files.writeString(dataDir, "not-a-directory", StandardCharsets.UTF_8);

        AuthService auth = new AuthService("admin", "admin");
        HttpRouter router = new HttpRouter(auth);
        new LicenseController(brokenStore, client, manager).register(router);
        HttpServer extra = startServer(router);
        try {
            HttpResponse<String> response = sendTo(baseUrlOf(extra), "PUT",
                    "/api/v1/license/telemetry", "{\"enabled\":true}",
                    auth.login("admin", "admin").token());
            assertEquals(500, response.statusCode(), response.body());
            assertEquals("PERSIST_FAILED", json(response).get("code"));
            assertFalse(brokenStore.current().telemetryEnabled(),
                    "写盘失败不得更新内存快照");
            assertEquals(KEY, brokenStore.current().apiKey(),
                    "写盘失败不得丢失已绑定 Key");
        } finally {
            extra.stop(0);
        }
    }

    private static HttpServer startServer(HttpRouter router) throws IOException {
        HttpServer created = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        created.createContext("/", router::dispatch);
        created.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        created.start();
        return created;
    }

    private static String baseUrlOf(HttpServer target) {
        return "http://127.0.0.1:" + target.getAddress().getPort();
    }

    private void download(String url, String apiKey, Path target)
            throws IOException, InterruptedException {
        downloads.incrementAndGet();
        if (interruptDownload) {
            throw new InterruptedException("download interrupted");
        }
        if (downloadFailure != null) {
            throw downloadFailure;
        }
        Files.createDirectories(target.getParent());
        Files.writeString(target, RULES, StandardCharsets.UTF_8);
    }

    private static CatalogSource catalogSource() {
        return new CatalogSource("alpha", "广告拦截", "官方列表", "FREE", "BLACK", 1000,
                "v1", "2026-01-01T00:00:00Z", "https://download.example/alpha.txt");
    }

    private HttpResponse<String> send(String method, String path, String jsonBody)
            throws Exception {
        return sendTo(baseUrl, method, path, jsonBody, token);
    }

    private HttpResponse<String> send(String method, String path, String jsonBody, String bearer)
            throws Exception {
        return sendTo(baseUrl, method, path, jsonBody, bearer);
    }

    private HttpResponse<String> sendTo(String targetBaseUrl, String method, String path,
                                        String jsonBody, String bearer) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(targetBaseUrl + path));
        if (bearer != null) {
            builder.header("Authorization", "Bearer " + bearer);
        }
        if (jsonBody == null) {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            builder.header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofString(
                            jsonBody, StandardCharsets.UTF_8));
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static Map<String, Object> json(HttpResponse<String> response) throws IOException {
        return JsonSupport.readMap(new ByteArrayInputStream(
                response.body().getBytes(StandardCharsets.UTF_8)));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> sources(Map<String, Object> body) {
        return (List<Map<String, Object>>) body.get("sources");
    }

    /** 取数值字段并强类型校验（Jackson 会把小整数解析为 Integer）。 */
    private static Number number(Map<String, Object> body, String field) {
        Object value = body.get(field);
        assertTrue(value instanceof Number, "字段 " + field + " 应为数值: " + value);
        return (Number) value;
    }

    private static String licenseJson(String tier) {
        return "{\"username\":\"u\",\"tier\":\"" + tier
                + "\",\"startAtMs\":1,\"expiresAtMs\":2,\"status\":\"ACTIVE\"}";
    }

    // Test scenario: 未绑定 Key 时状态为社区版：遥测默认开启、告知未确认、开关可编辑
    @Test
    void statusWithoutKeyReturnsCommunityEdition() throws Exception {
        HttpResponse<String> response = send("GET", "/api/v1/license/status", null);

        assertEquals(200, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertEquals(Boolean.FALSE, body.get("bound"));
        assertEquals("", body.get("apiKeyMasked"));
        assertEquals(Boolean.TRUE, body.get("telemetryEnabled"),
                "社区版默认开启遥测");
        assertEquals(Boolean.FALSE, body.get("telemetryNoticeSeen"),
                "首次登录前应处于未告知状态");
        assertFalse(body.containsKey("telemetryLocked"), "不得再下发锁定字段");
        assertEquals(Boolean.TRUE, body.get("valid"));
        assertEquals("COMMUNITY", body.get("tier"));
        assertEquals("社区版", body.get("tierName"));
        assertEquals("ACTIVE", body.get("status"));
        assertTrue(body.containsKey("startAtMs"));
        assertNull(body.get("startAtMs"));
        assertNull(body.get("expiresAtMs"));
        assertEquals(0, stub.licenseCalls.get(), "未绑定 Key 不应请求授权服务器");
    }

    // Test scenario: 社区版可一键关闭遥测并热生效，立即上报随即被拒 400
    @Test
    void telemetryCanBeDisabledWithoutApiKey() throws Exception {
        assertTrue(store.current().telemetryEnabled(), "社区版初始遥测开关应为开启");

        HttpResponse<String> response = send("PUT", "/api/v1/license/telemetry",
                "{\"enabled\":false}");

        assertEquals(200, response.statusCode(), response.body());
        assertEquals(Boolean.FALSE, json(response).get("telemetryEnabled"));
        assertFalse(store.current().telemetryEnabled());
        assertFalse(store.current().hasApiKey());
        assertEquals(0, stub.anonymousCalls.get());
        assertEquals(0, stub.telemetryCalls.get());

        HttpResponse<String> report = send("POST", "/api/v1/license/telemetry/report", null);
        assertEquals(400, report.statusCode(), report.body());
        assertEquals("TELEMETRY_DISABLED", json(report).get("code"));
        assertEquals(0, stub.anonymousCalls.get(), "关闭后不得触达网络");
    }

    // Test scenario: 未绑定 Key 时源列表仅返回本地缓存并给出提示
    @Test
    void sourcesWithoutKeyReturnsLocalSnapshotWithHint() throws Exception {
        HttpResponse<String> response = send("GET", "/api/v1/license/sources", null);

        assertEquals(200, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertTrue(sources(body).isEmpty());
        String message = String.valueOf(body.get("message"));
        assertTrue(message.contains("未配置 API Key"), message);
        assertEquals(0, stub.catalogCalls.get(), "未绑定 Key 不应请求目录接口");
    }

    // Test scenario: 保存 Key 前先向授权服务器校验，成功后回显授权信息与掩码
    @Test
    void saveKeyValidatesAndEchoesLicense() throws Exception {
        HttpResponse<String> response = send("PUT", "/api/v1/license/key",
                "{\"apiKey\":\"" + KEY + "\"}");

        assertEquals(200, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertEquals(Boolean.TRUE, body.get("bound"));
        assertEquals(MASKED, body.get("apiKeyMasked"));
        assertEquals(Boolean.TRUE, body.get("valid"));
        assertEquals("PRO", body.get("tier"));
        assertEquals("专业版", body.get("tierName"));
        assertEquals("u", body.get("username"));
        assertEquals(1L, ((Number) body.get("startAtMs")).longValue(),
                "授权开始时间必须透传");
        assertEquals(2L, ((Number) body.get("expiresAtMs")).longValue(),
                "授权到期时间必须透传");
        assertEquals("ACTIVE", body.get("status"));

        assertEquals(KEY, store.current().apiKey(), "校验通过后必须持久化 Key");
        assertEquals(1, stub.licenseCalls.get());
    }

    // Test scenario: 授权服务器 401 时保存 Key 返回 400 INVALID_API_KEY 且不落地
    @Test
    void saveKeyRejectedByServerReturnsInvalidApiKey() throws Exception {
        stub.licenseStatus = 401;

        HttpResponse<String> response = send("PUT", "/api/v1/license/key",
                "{\"apiKey\":\"bad-key\"}");

        assertEquals(400, response.statusCode(), response.body());
        assertEquals("INVALID_API_KEY", json(response).get("code"));
        assertFalse(store.current().hasApiKey(), "无效 Key 不得写入本地");
    }

    // Test scenario: 授权服务器 5xx 时保存 Key 返回 502 LICENSE_UNAVAILABLE
    @Test
    void saveKeyWithServerErrorReturns502() throws Exception {
        stub.licenseStatus = 500;

        HttpResponse<String> response = send("PUT", "/api/v1/license/key",
                "{\"apiKey\":\"" + KEY + "\"}");

        assertEquals(502, response.statusCode(), response.body());
        assertEquals("LICENSE_UNAVAILABLE", json(response).get("code"));
        assertFalse(store.current().hasApiKey());
    }

    // Test scenario: 保存 Key 请求体缺失或为空时返回 400 BAD_REQUEST
    @Test
    void saveKeyWithoutBodyOrFieldReturns400() throws Exception {
        HttpResponse<String> emptyBody = send("PUT", "/api/v1/license/key", null);
        assertEquals(400, emptyBody.statusCode(), emptyBody.body());
        assertEquals("BAD_REQUEST", json(emptyBody).get("code"));

        HttpResponse<String> missingField = send("PUT", "/api/v1/license/key",
                "{\"other\":1}");
        assertEquals(400, missingField.statusCode(), missingField.body());
        assertEquals("BAD_REQUEST", json(missingField).get("code"));
        assertEquals(0, stub.licenseCalls.get(), "非法请求不应触达授权服务器");
    }

    // Test scenario: 请求体为非法 JSON 时按缺少字段处理，返回 400
    @Test
    void saveKeyWithMalformedJsonReturns400() throws Exception {
        HttpResponse<String> response = send("PUT", "/api/v1/license/key", "{");

        assertEquals(400, response.statusCode(), response.body());
        assertEquals("BAD_REQUEST", json(response).get("code"));
    }

    // Test scenario: 提交空 Key 表示清除绑定回到社区版，不请求授权服务器且保留遥测开关
    @Test
    void emptyKeyUnbindsWithoutServerCall() throws Exception {
        store.update(KEY, true);

        HttpResponse<String> response = send("PUT", "/api/v1/license/key",
                "{\"apiKey\":\"   \"}");

        assertEquals(200, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertEquals(Boolean.FALSE, body.get("bound"));
        assertEquals(Boolean.TRUE, body.get("telemetryEnabled"),
                "清除 Key 不得改动遥测开关");
        assertFalse(body.containsKey("telemetryLocked"));
        assertFalse(store.current().hasApiKey());
        assertEquals(0, stub.licenseCalls.get());
    }

    // Test scenario: 已绑定 Key 查询状态成功时返回服务端授权信息
    @Test
    void statusWithValidKeyReturnsServerLicense() throws Exception {
        store.update(KEY, false);

        HttpResponse<String> response = send("GET", "/api/v1/license/status", null);

        assertEquals(200, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertEquals(Boolean.TRUE, body.get("bound"));
        assertEquals(Boolean.TRUE, body.get("valid"));
        assertEquals("PRO", body.get("tier"));
        assertEquals("专业版", body.get("tierName"));
        assertEquals("u", body.get("username"));
        assertEquals("ACTIVE", body.get("status"));
        assertFalse(body.containsKey("error"), "正常响应不应带 error 字段");
        assertEquals(Boolean.FALSE, body.get("telemetryEnabled"),
                "已绑定应回显存储的遥测开关");
        assertEquals(Boolean.FALSE, body.get("telemetryNoticeSeen"));
        assertFalse(body.containsKey("telemetryLocked"));
        assertEquals(1, stub.licenseCalls.get());
    }

    // Test scenario: 已绑定 Key 但授权失效（401）时仍返回 200 并提示无效
    @Test
    void statusWithInvalidKeyMarksInvalidButKeepsCommunityTier() throws Exception {
        store.update(KEY, false);
        stub.licenseStatus = 401;

        HttpResponse<String> response = send("GET", "/api/v1/license/status", null);

        assertEquals(200, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertEquals(Boolean.TRUE, body.get("bound"));
        assertEquals(Boolean.FALSE, body.get("valid"));
        assertEquals("COMMUNITY", body.get("tier"));
        assertEquals("社区版", body.get("tierName"));
        assertEquals("INVALID", body.get("status"));

        assertEquals("授权无效或已过期", body.get("error"));
    }

    // Test scenario: 授权服务器 5xx 时状态查询返回 502 LICENSE_UNAVAILABLE
    @Test
    void statusWithServerErrorReturns502() throws Exception {
        store.update(KEY, false);
        stub.licenseStatus = 500;

        HttpResponse<String> response = send("GET", "/api/v1/license/status", null);

        assertEquals(502, response.statusCode(), response.body());
        assertEquals("LICENSE_UNAVAILABLE", json(response).get("code"));
    }

    // Test scenario: 授权服务器不可达时状态查询返回 502 LICENSE_UNREACHABLE
    @Test
    void statusWhenServerUnreachableReturns502() throws Exception {
        store.update(KEY, false);
        stub.close();

        HttpResponse<String> response = send("GET", "/api/v1/license/status", null);

        assertEquals(502, response.statusCode(), response.body());
        assertEquals("LICENSE_UNREACHABLE", json(response).get("code"));
    }

    // Test scenario: FREE / PREMIUM / 未知层级分别映射为授权免费版、高级版、未知版本
    @Test
    void tierNamesAreLocalizedForEveryTier() throws Exception {
        String[] tiers = {"FREE", "PREMIUM", "GOLD"};
        String[] names = {"授权免费版", "高级版", "未知版本"};
        for (int i = 0; i < tiers.length; i++) {
            stub.licenseBody = licenseJson(tiers[i]);
            HttpResponse<String> response = send("PUT", "/api/v1/license/key",
                    "{\"apiKey\":\"" + KEY + "\"}");
            assertEquals(200, response.statusCode(), response.body());
            assertEquals(names[i], json(response).get("tierName"),
                    "层级 " + tiers[i] + " 的展示名不正确");
        }
    }

    // Test scenario: 目录拉取成功后合并本地加载状态（未启用、未加载）
    @Test
    void sourcesFetchesCatalogAndMergesLocalState() throws Exception {
        store.update(KEY, false);

        HttpResponse<String> response = send("GET", "/api/v1/license/sources", null);

        assertEquals(200, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        List<Map<String, Object>> rows = sources(body);
        assertEquals(1, rows.size());
        Map<String, Object> row = rows.get(0);
        assertEquals("alpha", row.get("id"));
        assertEquals("广告拦截", row.get("name"));
        assertEquals("BLACK", row.get("listType"));
        assertEquals(1000, row.get("ruleCount"), "未加载时展示目录声明规则数");
        assertEquals("v1", row.get("version"));
        assertEquals("2026-01-01T00:00:00Z", row.get("updatedAt"));
        assertEquals(Boolean.FALSE, row.get("enabled"));
        assertEquals("NOT_LOADED", row.get("loadedStatus"));
        assertEquals("", row.get("lastError"));
        assertFalse(body.containsKey("message"), "正常目录响应不需要提示");
        assertEquals(1, stub.catalogCalls.get());
        assertTrue(manager.hasSource("alpha"), "目录应已写入本地快照");
    }

    // Test scenario: 目录 401 时返回 200 并保留上次成功拉取的本地列表
    @Test
    void sourcesKeepLocalSnapshotWhenForbidden() throws Exception {
        store.update(KEY, false);
        assertEquals(200, send("GET", "/api/v1/license/sources", null).statusCode());

        stub.catalogStatus = 401;
        HttpResponse<String> response = send("GET", "/api/v1/license/sources", null);

        assertEquals(200, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertEquals(1, sources(body).size(), "授权失效不得清空本地列表");
        String message = String.valueOf(body.get("message"));
        assertTrue(message.contains("授权无效或已过期"), message);
        assertEquals(2, stub.catalogCalls.get());
        assertTrue(manager.hasSource("alpha"));
    }

    // Test scenario: 目录 5xx 时返回 502 CATALOG_UNAVAILABLE
    @Test
    void sourcesWithServerErrorReturns502() throws Exception {
        store.update(KEY, false);
        stub.catalogStatus = 500;

        HttpResponse<String> response = send("GET", "/api/v1/license/sources", null);

        assertEquals(502, response.statusCode(), response.body());
        assertEquals("CATALOG_UNAVAILABLE", json(response).get("code"));
    }

    // Test scenario: 目录接口不可达时返回 200 与本地缓存提示（可用性优先）
    @Test
    void sourcesWhenServerUnreachableReturns200WithHint() throws Exception {
        store.update(KEY, false);
        stub.close();

        HttpResponse<String> response = send("GET", "/api/v1/license/sources", null);

        assertEquals(200, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        String message = String.valueOf(body.get("message"));
        assertTrue(message.contains("无法连接授权服务器"), message);
    }

    // Test scenario: 未配置 Key 时开启源返回 400 NO_API_KEY，不触发下载
    @Test
    void enableRequiresApiKey() throws Exception {
        manager.refreshCatalog(List.of(catalogSource()));

        HttpResponse<String> response = send("POST",
                "/api/v1/license/sources/alpha/enable", null);

        assertEquals(400, response.statusCode(), response.body());
        assertEquals("NO_API_KEY", json(response).get("code"));
        assertEquals(0, downloads.get());
    }

    // Test scenario: 开启目录中不存在的源返回 404 NOT_FOUND
    @Test
    void enableUnknownSourceReturns404() throws Exception {
        store.update(KEY, false);
        manager.refreshCatalog(List.of(catalogSource()));

        HttpResponse<String> response = send("POST",
                "/api/v1/license/sources/ghost/enable", null);

        assertEquals(404, response.statusCode(), response.body());
        assertEquals("NOT_FOUND", json(response).get("code"));
        assertEquals(0, downloads.get());
    }

    // Test scenario: 开启源成功下载并加载规则，返回 ok 且引擎快照包含该组
    @Test
    void enableLoadsRulesAndReturnsOk() throws Exception {
        store.update(KEY, false);
        manager.refreshCatalog(List.of(catalogSource()));

        HttpResponse<String> response = send("POST",
                "/api/v1/license/sources/alpha/enable", null);

        assertEquals(200, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertEquals(Boolean.TRUE, body.get("ok"));
        assertEquals("已加载，规则将在引擎旁路重建后生效", body.get("message"));
        assertEquals(1, downloads.get());
        assertEquals(KEY, store.current().apiKey());

        ApiSourceView view = manager.views().get(0);
        assertTrue(view.enabled());
        assertEquals("LOADED", view.loadedStatus());
        assertEquals(2, view.ruleCount());
        assertEquals(1, manager.compiledGroups().size());
        assertEquals("api-alpha", manager.compiledGroups().get(0).id());
    }

    // Test scenario: 下载失败时开启源返回 502 DOWNLOAD_FAILED，本地状态置 ERROR
    @Test
    void enableDownloadFailureReturns502() throws Exception {
        store.update(KEY, false);
        manager.refreshCatalog(List.of(catalogSource()));
        downloadFailure = new IOException("boom");

        HttpResponse<String> response = send("POST",
                "/api/v1/license/sources/alpha/enable", null);

        assertEquals(502, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertEquals("DOWNLOAD_FAILED", body.get("code"));
        assertEquals("boom", body.get("message"));
        assertEquals("ERROR", manager.views().get(0).loadedStatus());
        assertTrue(manager.compiledGroups().isEmpty());
    }

    // Test scenario: 下载被中断时开启源返回 502 DOWNLOAD_INTERRUPTED
    @Test
    void enableInterruptedDownloadReturns502() throws Exception {
        store.update(KEY, false);
        manager.refreshCatalog(List.of(catalogSource()));
        interruptDownload = true;

        HttpResponse<String> response = send("POST",
                "/api/v1/license/sources/alpha/enable", null);

        assertEquals(502, response.statusCode(), response.body());
        assertEquals("DOWNLOAD_INTERRUPTED", json(response).get("code"));
    }

    // Test scenario: 管理器关闭后开启源返回 400 BAD_STATE
    @Test
    void enableAfterManagerClosedReturns400BadState() throws Exception {
        store.update(KEY, false);
        manager.refreshCatalog(List.of(catalogSource()));
        manager.close();

        HttpResponse<String> response = send("POST",
                "/api/v1/license/sources/alpha/enable", null);

        assertEquals(400, response.statusCode(), response.body());
        assertEquals("BAD_STATE", json(response).get("code"));
    }

    // Test scenario: 关闭已加载源返回 ok，并立即从引擎快照移除
    @Test
    void disableUnloadsAndReturnsOk() throws Exception {
        store.update(KEY, false);
        manager.refreshCatalog(List.of(catalogSource()));
        assertEquals(200, send("POST", "/api/v1/license/sources/alpha/enable", null)
                .statusCode());

        HttpResponse<String> response = send("POST",
                "/api/v1/license/sources/alpha/disable", null);

        assertEquals(200, response.statusCode(), response.body());
        assertEquals(Boolean.TRUE, json(response).get("ok"));
        ApiSourceView view = manager.views().get(0);
        assertFalse(view.enabled());
        assertEquals("NOT_LOADED", view.loadedStatus());
        assertTrue(manager.compiledGroups().isEmpty());
    }

    // Test scenario: 关闭未知源返回 404 NOT_FOUND
    @Test
    void disableUnknownSourceReturns404() throws Exception {
        HttpResponse<String> response = send("POST",
                "/api/v1/license/sources/ghost/disable", null);

        assertEquals(404, response.statusCode(), response.body());
        assertEquals("NOT_FOUND", json(response).get("code"));
    }

    // Test scenario: 遥测默认开启，可一键切换并落地（社区版与授权版一致）
    @Test
    void telemetryTogglePersistsAndDefaultsOn() throws Exception {
        assertTrue(store.current().telemetryEnabled(), "遥测默认必须开启");

        HttpResponse<String> off = send("PUT", "/api/v1/license/telemetry",
                "{\"enabled\":false}");
        assertEquals(200, off.statusCode(), off.body());
        assertEquals(Boolean.FALSE, json(off).get("telemetryEnabled"));
        assertFalse(store.current().telemetryEnabled(), "开关必须写入本地设置");

        HttpResponse<String> on = send("PUT", "/api/v1/license/telemetry",
                "{\"enabled\":true}");
        assertEquals(200, on.statusCode(), on.body());
        assertEquals(Boolean.TRUE, json(on).get("telemetryEnabled"));
        assertTrue(store.current().telemetryEnabled());
        assertEquals("", store.current().apiKey(), "切换遥测不得影响绑定状态");
    }

    // Test scenario: 遥测请求体缺少 enabled 字段（或为空）返回 400 BAD_REQUEST
    @Test
    void telemetryMissingFieldReturns400() throws Exception {
        assertTrue(store.update(KEY, null));

        HttpResponse<String> noBody = send("PUT", "/api/v1/license/telemetry", null);
        assertEquals(400, noBody.statusCode(), noBody.body());
        assertEquals("BAD_REQUEST", json(noBody).get("code"));

        HttpResponse<String> missing = send("PUT", "/api/v1/license/telemetry",
                "{\"other\":true}");
        assertEquals(400, missing.statusCode(), missing.body());
        assertEquals("BAD_REQUEST", json(missing).get("code"));
        assertTrue(store.current().telemetryEnabled(), "非法请求不得改动遥测开关");
    }

    // Test scenario: 社区版（未绑定 Key）立即上报走匿名端点 202，报文含 clientId 与延迟分位
    @Test
    void reportTelemetryWithoutKeyPostsAnonymously() throws Exception {
        HttpResponse<String> response = send("POST",
                "/api/v1/license/telemetry/report", null);

        assertEquals(202, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertEquals(Boolean.TRUE, body.get("reported"));
        assertEquals(200, ((Number) body.get("status")).intValue());
        assertEquals(1, stub.anonymousCalls.get(), "社区版必须匿名上报");
        assertEquals(0, stub.telemetryCalls.get(), "社区版不得走认证端点");
        assertNull(stub.anonymousAuthorization.get(), "匿名上报不得携带 Authorization");
        assertEquals(identity.clientId(), stub.anonymousBody.get("clientId"),
                "匿名上报必须携带持久化 clientId");
        assertEquals(100L, number(stub.anonymousBody, "queryTotal").longValue());
        assertEquals(20L, number(stub.anonymousBody, "blockedTotal").longValue());
        assertEquals(9.5d, number(stub.anonymousBody, "peakQps").doubleValue());
        assertEquals(1.0d, number(stub.anonymousBody, "latencyP50Ms").doubleValue());
        assertEquals(2.0d, number(stub.anonymousBody, "latencyP95Ms").doubleValue());
        assertEquals(3.0d, number(stub.anonymousBody, "latencyP99Ms").doubleValue());
        assertEquals(4.0d, number(stub.anonymousBody, "latencyP999Ms").doubleValue());
    }

    // Test scenario: 已绑定 Key 但遥测关闭时立即上报返回 400 TELEMETRY_DISABLED 且不触达网络
    @Test
    void reportTelemetryWhenBoundButDisabledReturns400() throws Exception {
        assertTrue(store.update(KEY, false));

        HttpResponse<String> response = send("POST",
                "/api/v1/license/telemetry/report", null);

        assertEquals(400, response.statusCode(), response.body());
        assertEquals("TELEMETRY_DISABLED", json(response).get("code"));
        assertEquals(0, stub.telemetryCalls.get());
        assertEquals(0, stub.anonymousCalls.get());
    }

    // Test scenario: 已绑定 Key 且开启时立即上报走认证端点并携带 Bearer
    @Test
    void reportTelemetryWhenBoundAndEnabledPostsAuthenticated() throws Exception {
        assertTrue(store.update(KEY, true));

        HttpResponse<String> response = send("POST",
                "/api/v1/license/telemetry/report", null);

        assertEquals(202, response.statusCode(), response.body());
        assertEquals(Boolean.TRUE, json(response).get("reported"));
        assertEquals(1, stub.telemetryCalls.get());
        assertEquals(0, stub.anonymousCalls.get());
        assertEquals("Bearer " + KEY, stub.telemetryAuthorization.get());
        assertEquals(1.0d, stub.telemetryBody.get("latencyP50Ms"));
    }

    // Test scenario: 授权服务器拒绝上报（非 2xx）时返回 502 TELEMETRY_REJECTED
    @Test
    void reportTelemetryRejectedByServerReturns502() throws Exception {
        assertTrue(store.update(KEY, true));
        stub.telemetryStatus = 500;

        HttpResponse<String> response = send("POST",
                "/api/v1/license/telemetry/report", null);

        assertEquals(502, response.statusCode(), response.body());
        assertEquals("TELEMETRY_REJECTED", json(response).get("code"));
    }

    // Test scenario: 授权版 Key 失效（401）时自动降级匿名上报，返回 202 + degraded 与提示
    @Test
    void reportTelemetryDegradesToAnonymousWhenApiKeyRejected() throws Exception {
        assertTrue(store.update(KEY, true));
        stub.telemetryStatus = 401;
        stub.anonymousStatus = 202;

        HttpResponse<String> response = send("POST",
                "/api/v1/license/telemetry/report", null);

        assertEquals(202, response.statusCode(), response.body());
        Map<String, Object> body = json(response);
        assertEquals(Boolean.TRUE, body.get("reported"));
        assertEquals(202, ((Number) body.get("status")).intValue());
        assertEquals(Boolean.TRUE, body.get("anonymous"), "降级必须走匿名端点");
        assertEquals(Boolean.TRUE, body.get("degraded"), "Key 失效必须标记降级");
        assertEquals("API Key 无效或已过期，已自动降级为匿名上报", body.get("message"));
        assertEquals(1, stub.telemetryCalls.get(), "应先尝试授权端点");
        assertEquals(1, stub.anonymousCalls.get(), "401 后必须匿名重试一次");
        assertNull(stub.anonymousAuthorization.get(), "匿名降级不得携带 Authorization");
        assertEquals(identity.clientId(), stub.anonymousBody.get("clientId"),
                "匿名降级必须携带持久化 clientId");
    }

    // Test scenario: 匿名降级也失败时返回 502 TELEMETRY_REJECTED，不误报成功
    @Test
    void reportTelemetryDegradeFailureReturns502() throws Exception {
        assertTrue(store.update(KEY, true));
        stub.telemetryStatus = 401;
        stub.anonymousStatus = 500;

        HttpResponse<String> response = send("POST",
                "/api/v1/license/telemetry/report", null);

        assertEquals(502, response.statusCode(), response.body());
        assertEquals("TELEMETRY_REJECTED", json(response).get("code"));
        assertEquals(1, stub.anonymousCalls.get());
    }

    // Test scenario: 授权服务器不可达时立即上报返回 502 TELEMETRY_UNREACHABLE
    @Test
    void reportTelemetryWhenServerUnreachableReturns502() throws Exception {
        assertTrue(store.update(KEY, true));
        stub.close();

        HttpResponse<String> response = send("POST",
                "/api/v1/license/telemetry/report", null);

        assertEquals(502, response.statusCode(), response.body());
        assertEquals("TELEMETRY_UNREACHABLE", json(response).get("code"));
    }

    // Test scenario: 未装配遥测上报器（3 参构造）时立即上报返回 503 TELEMETRY_UNAVAILABLE
    @Test
    void reportTelemetryWithoutReporterReturns503() throws Exception {
        AuthService auth = new AuthService("admin", "admin");
        HttpRouter router = new HttpRouter(auth);
        new LicenseController(store, client, manager).register(router);
        HttpServer extra = startServer(router);
        try {
            HttpResponse<String> response = sendTo(baseUrlOf(extra), "POST",
                    "/api/v1/license/telemetry/report", null,
                    auth.login("admin", "admin").token());

            assertEquals(503, response.statusCode(), response.body());
            assertEquals("TELEMETRY_UNAVAILABLE", json(response).get("code"));
            assertEquals(0, stub.anonymousCalls.get());
        } finally {
            extra.stop(0);
        }
    }

    // Test scenario: 首次登录告知状态持久化并回显，非法请求体 400
    @Test
    void telemetryNoticeStatePersistsAndRejectsMalformedBody() throws Exception {
        assertEquals(Boolean.FALSE, json(send("GET", "/api/v1/license/status", null))
                .get("telemetryNoticeSeen"));

        HttpResponse<String> bad = send("PUT", "/api/v1/license/notice", "{\"other\":true}");
        assertEquals(400, bad.statusCode(), bad.body());
        assertEquals("BAD_REQUEST", json(bad).get("code"));
        assertFalse(store.current().telemetryNoticeSeen());

        HttpResponse<String> ok = send("PUT", "/api/v1/license/notice",
                "{\"telemetryNoticeSeen\":true}");
        assertEquals(200, ok.statusCode(), ok.body());
        assertEquals(Boolean.TRUE, json(ok).get("telemetryNoticeSeen"));
        assertTrue(store.current().telemetryNoticeSeen());
        assertEquals(Boolean.TRUE, json(send("GET", "/api/v1/license/status", null))
                .get("telemetryNoticeSeen"));
    }

    // Test scenario: 无 Bearer Token 访问授权接口被鉴权闸门拦截为 401
    @Test
    void requestsWithoutTokenAreRejected() throws Exception {
        HttpResponse<String> response = send("GET", "/api/v1/license/status", null, null);

        assertEquals(401, response.statusCode(), response.body());
        assertEquals("UNAUTHORIZED", json(response).get("code"));
    }

    // Test scenario: 保存 Key 时授权服务器不可达，返回 502 LICENSE_UNREACHABLE 且不落地
    @Test
    void saveKeyWhenServerUnreachableReturns502() throws Exception {
        stub.close();

        HttpResponse<String> response = send("PUT", "/api/v1/license/key",
                "{\"apiKey\":\"" + KEY + "\"}");

        assertEquals(502, response.statusCode(), response.body());
        assertEquals("LICENSE_UNREACHABLE", json(response).get("code"));
        assertFalse(store.current().hasApiKey(), "不可达时不得保存 Key");
    }

    /** 授权服务器桩：可切换状态码与响应体，记录认证/匿名遥测调用与报文。 */
    private static final class StubApi implements AutoCloseable {

        private static final String LICENSE_JSON = licenseJson("PRO");

        private final HttpServer server;
        private final AtomicBoolean closed = new AtomicBoolean();
        final AtomicInteger licenseCalls = new AtomicInteger();
        final AtomicInteger catalogCalls = new AtomicInteger();
        final AtomicInteger telemetryCalls = new AtomicInteger();
        final AtomicInteger anonymousCalls = new AtomicInteger();
        final AtomicReference<String> telemetryAuthorization = new AtomicReference<>();
        final AtomicReference<String> anonymousAuthorization = new AtomicReference<>();
        final Map<String, Object> telemetryBody = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Object> anonymousBody = new java.util.concurrent.ConcurrentHashMap<>();

        volatile int licenseStatus = 200;
        volatile String licenseBody = LICENSE_JSON;
        volatile int catalogStatus = 200;
        volatile int telemetryStatus = 200;
        /** 匿名端点独立状态码：用于验证“授权 401 → 匿名降级成功”不被认证端点状态码污染。 */
        volatile int anonymousStatus = 200;
        volatile String catalogBody = """
                {"sources":[{"id":"alpha","name":"广告拦截","description":"官方列表",
                "requiredTier":"FREE","listType":"BLACK","ruleCount":1000,"version":"v1",
                "updatedAt":"2026-01-01T00:00:00Z",
                "downloadUrl":"https://download.example/alpha.txt"}]}
                """;

        StubApi() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/api/", this::handle);
            server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
            server.start();
        }

        String baseUrl() {
            return "http://127.0.0.1:" + server.getAddress().getPort() + "/api";
        }

        private void handle(HttpExchange exchange) throws IOException {
            try {
                String path = exchange.getRequestURI().getPath();
                if ("/api/v1/license".equals(path)) {
                    licenseCalls.incrementAndGet();
                    respond(exchange, licenseStatus, licenseBody);
                } else if ("/api/v1/catalog".equals(path)) {
                    catalogCalls.incrementAndGet();
                    respond(exchange, catalogStatus, catalogBody);
                } else if ("/api/v1/telemetry".equals(path)) {
                    telemetryCalls.incrementAndGet();
                    telemetryAuthorization.set(
                            exchange.getRequestHeaders().getFirst("Authorization"));
                    record(exchange, telemetryBody);
                    respond(exchange, telemetryStatus, "{}");
                } else if ("/api/v1/telemetry/anonymous".equals(path)) {
                    anonymousCalls.incrementAndGet();
                    anonymousAuthorization.set(
                            exchange.getRequestHeaders().getFirst("Authorization"));
                    record(exchange, anonymousBody);
                    respond(exchange, anonymousStatus, "{}");
                } else {
                    respond(exchange, 404, "{}");
                }
            } finally {
                exchange.close();
            }
        }

        private static void record(HttpExchange exchange, Map<String, Object> target)
                throws IOException {
            target.clear();
            JsonNode node = JsonSupport.MAPPER.readTree(
                    exchange.getRequestBody().readAllBytes());
            node.fields().forEachRemaining(entry -> target.put(entry.getKey(),
                    JsonSupport.MAPPER.convertValue(entry.getValue(), Object.class)));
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

        @Override
        public void close() {
            if (closed.compareAndSet(false, true)) {
                server.stop(0);
            }
        }
    }
}