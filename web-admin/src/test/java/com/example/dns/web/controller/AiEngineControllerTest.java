/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 */

package com.example.dns.web.controller;

import com.example.dns.web.WebAdminServer.AiEngineFacade;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link AiEngineController} 端点单测：facade 缺位降级（200 available:false /
 * 空版本表）、快照与云端列表透传、立即对齐触发计数、鉴权 401。
 */
class AiEngineControllerTest {

    private HttpServer server;
    private String bearer;
    private final HttpClient client = HttpClient.newHttpClient();

    /** 挂载指定 facade 的独立服务（null = 未装配场景）。 */
    private void startWith(AiEngineFacade facade) throws IOException {
        AuthService auth = new AuthService("admin", "admin");
        HttpRouter router = new HttpRouter(auth);
        new AiEngineController(facade).register(router);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.createContext("/", router::dispatch);
        server.start();
        bearer = auth.login("admin", "admin").token();
    }

    @BeforeEach
    void setUp() throws IOException {
        startWith(null);
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    private HttpResponse<String> get(String path) throws Exception {
        return client.send(HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path))
                .header("Authorization", "Bearer " + bearer)
                .GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void missingFacadeDegradesWithoutErrors() throws Exception {
        HttpResponse<String> status = get("/api/v1/ai/engine/status");
        assertEquals(200, status.statusCode());
        assertTrue(status.body().contains("\"available\":false"));
        // 防伪红线：降级响应必须携带指标字段且一律 null/空串，绝不返回默认模型指标
        assertTrue(status.body().contains("\"modelVersion\":\"\""),
                "降级时 modelVersion 必须为空串");
        assertTrue(status.body().contains("\"accuracy\":null"),
                "降级时 accuracy 必须为 null（不得有 95.71 等硬编码）");
        assertTrue(status.body().contains("\"trainSamples\":null"),
                "降级时 trainSamples 必须为 null");
        assertTrue(status.body().contains("\"releaseDate\":\"\""),
                "降级时 releaseDate 必须为空串");
        assertTrue(!status.body().contains("95.71") && !status.body().contains("1654383"),
                "降级响应绝不允许出现任何硬编码指标数值");

        HttpResponse<String> versions = get("/api/v1/ai/model/versions");
        assertEquals(200, versions.statusCode());
        assertEquals("{\"versions\":[]}", versions.body(), "未装配返回空表而非 404/500");
    }

    @Test
    void facadePassesThroughRealModelMetrics() throws Exception {
        server.stop(0);
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("available", true);
        snapshot.put("engineEnabled", true);
        snapshot.put("localModelVersion", "v1.0.2-Lite");
        snapshot.put("modelVersion", "v1.0.2-Lite");
        snapshot.put("accuracy", 0.9899);
        snapshot.put("trainSamples", 406692L);
        snapshot.put("releaseDate", "2026-12-05");
        startWith(new AiEngineFacade(() -> snapshot, () -> "{\"versions\":[]}", null));

        HttpResponse<String> status = get("/api/v1/ai/engine/status");
        assertEquals(200, status.statusCode());
        assertTrue(status.body().contains("\"accuracy\":0.9899"),
                "已加载模型必须透传真实 accuracy");
        assertTrue(status.body().contains("\"trainSamples\":406692"),
                "已加载模型必须透传真实 trainSamples");
        assertTrue(status.body().contains("\"releaseDate\":\"2026-12-05\""));
    }

    @Test
    void facadePassesThroughSnapshotAndCloudList() throws Exception {
        server.stop(0);
        AtomicInteger triggers = new AtomicInteger();
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("available", true);
        snapshot.put("engineEnabled", true);
        snapshot.put("pinnedVersion", "v1.2.0");
        snapshot.put("localModelVersion", "v1.0.1");
        snapshot.put("allowlistCount", 4213);
        startWith(new AiEngineFacade(() -> snapshot,
                () -> "{\"versions\":[{\"version\":\"v1.2.0\"}]}",
                triggers::incrementAndGet));

        HttpResponse<String> status = get("/api/v1/ai/engine/status");
        assertEquals(200, status.statusCode());
        assertTrue(status.body().contains("\"allowlistCount\":4213"));
        assertTrue(status.body().contains("\"localModelVersion\":\"v1.0.1\""));

        HttpResponse<String> versions = get("/api/v1/ai/model/versions");
        assertEquals(200, versions.statusCode());
        assertEquals("{\"versions\":[{\"version\":\"v1.2.0\"}]}", versions.body(),
                "云端列表原样透传（浏览器不接触 API Key）");

        HttpResponse<String> check = client.send(HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + server.getAddress().getPort()
                                + "/api/v1/ai/engine/check"))
                .header("Authorization", "Bearer " + bearer)
                .POST(HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, check.statusCode());
        assertTrue(check.body().contains("\"ok\":true"));
        assertEquals(1, triggers.get(), "“立即对齐”端点必须真实触发一次");
    }

    @Test
    void unauthenticatedRequestsRejected401() throws Exception {
        HttpResponse<String> anon = client.send(HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + server.getAddress().getPort()
                                + "/api/v1/ai/engine/status"))
                .GET().build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(401, anon.statusCode(), "状态端点必须走控制台会话鉴权");
    }
}