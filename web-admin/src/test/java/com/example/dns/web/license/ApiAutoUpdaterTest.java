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
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link ApiAutoUpdater} 单测：到期判定边界、策略持久化回环与校验拒绝、
 * 损坏回退、runOnce 全链路（打桩目录 + 管理器假下载器）、无 Key 静默跳过。
 */
class ApiAutoUpdaterTest {

    @TempDir
    Path dataDir;

    private StubApi stub;
    private LicenseSettingsStore settings;
    private AtomicInteger downloads;
    private Path rulesDir;

    @BeforeEach
    void setUp() throws IOException {
        stub = new StubApi();
        settings = new LicenseSettingsStore(dataDir);
        settings.update("k", null);
        downloads = new AtomicInteger();
        rulesDir = Files.createDirectories(dataDir.resolve("rules"));
    }

    @AfterEach
    void tearDown() {
        if (stub != null) {
            stub.close();
        }
    }

    private ApiRuleSourceManager newManager() {
        return ApiRuleSourceManager.open(rulesDir, (url, key, target) -> {
            downloads.incrementAndGet();
            Files.write(target, "blocked.example\nfoo.example\n".getBytes(StandardCharsets.UTF_8));
        });
    }

    @Test
    void isDueBoundaryMissingAndGarbage() {
        Instant now = Instant.parse("2026-12-03T12:00:00Z");
        assertTrue(ApiAutoUpdater.isDue("2026-12-02T12:00:00Z", 1, now), "整 1 天到期");
        assertFalse(ApiAutoUpdater.isDue("2026-12-03T11:59:59Z", 1, now), "差 1 秒未到期");
        assertTrue(ApiAutoUpdater.isDue("", 30, now), "从未运行视为到期");
        assertTrue(ApiAutoUpdater.isDue("garbage", 30, now), "不可解析视为到期");
        assertFalse(ApiAutoUpdater.isDue("2026-12-01T12:00:00Z", 30, now), "周期内不触发");
    }

    @Test
    void configRoundTripAndValidation() throws Exception {
        Path file = dataDir.resolve("auto-rt.tsv");
        try (ApiRuleSourceManager manager = newManager();
                ApiAutoUpdater updater = new ApiAutoUpdater(file, settings,
                        new ApiLicenseClient(stub.baseUrl()), manager)) {
            assertThrows(IllegalArgumentException.class, () -> updater.update(true, 5));
            assertThrows(IllegalArgumentException.class, () -> updater.update(true, 0));
            assertThrows(IllegalArgumentException.class, () -> updater.update(true, 365));
            assertFalse(updater.config().enabled(), "默认关闭");
            assertEquals(7, updater.config().intervalDays());

            updater.update(true, 30);
            assertTrue(updater.config().enabled());
            assertTrue(Files.isRegularFile(file), "配置需原子落盘");
        }
        // 新实例回读同一 tsv
        try (ApiRuleSourceManager manager = newManager();
                ApiAutoUpdater reopened = new ApiAutoUpdater(file, settings,
                        new ApiLicenseClient(stub.baseUrl()), manager)) {
            assertTrue(reopened.config().enabled());
            assertEquals(30, reopened.config().intervalDays());
        }
    }

    @Test
    void corruptConfigFallsBackToDefaults() throws Exception {
        Path file = dataDir.resolve("auto-broken.tsv");
        Files.writeString(file, "notabool\t999\tgARBAGE", StandardCharsets.UTF_8);
        try (ApiRuleSourceManager manager = newManager();
                ApiAutoUpdater updater = new ApiAutoUpdater(file, settings,
                        new ApiLicenseClient(stub.baseUrl()), manager)) {
            assertFalse(updater.config().enabled(), "首字段非法回退关闭");
            assertEquals(7, updater.config().intervalDays(), "非法周期回默认");
        }
    }

    @Test
    void runOnceSyncsCatalogAndRepullsOnVersionBump() throws Exception {
        try (ApiRuleSourceManager manager = newManager();
                ApiAutoUpdater updater = new ApiAutoUpdater(
                        dataDir.resolve("auto-run.tsv"), settings,
                        new ApiLicenseClient(stub.baseUrl()), manager)) {
            // 无启用源：同步目录但零下载
            assertEquals(0, updater.runOnce(), "无启用源时不下载");
            assertEquals(1, stub.catalogHits, "runOnce 必须先同步目录");
            assertEquals(0, downloads.get());

            // 手动启用目录源（记录下载基线）
            manager.refreshCatalog(List.of(stub.source()));
            manager.enable("adblock-test", "k");
            int afterEnable = downloads.get();
            assertTrue(afterEnable >= 1, "enable 应下载一次");

            // 版本未变：幂等，零增量下载
            assertEquals(1, updater.runOnce(), "已启用 1 源刷新");
            assertEquals(0, downloads.get() - afterEnable, "版本一致复用缓存，不重下");

            // 版本 bump：本轮重拉
            stub.bumpVersion();
            assertEquals(1, updater.runOnce());
            assertEquals(1, downloads.get() - afterEnable, "新版本必须触发重拉");
            assertFalse(updater.config().lastRunAt().isBlank(), "成功轮次回写 lastRunAt");
            assertFalse(ApiAutoUpdater.isDue(updater.config().lastRunAt(),
                    updater.config().intervalDays(), Instant.now()),
                    "刚运行完周期内不得判到期");
        }
    }

    @Test
    void runOnceWithoutApiKeySkipsNetwork() throws Exception {
        settings.update("", null);
        try (ApiRuleSourceManager manager = newManager();
                ApiAutoUpdater updater = new ApiAutoUpdater(
                        dataDir.resolve("auto-nokey.tsv"), settings,
                        new ApiLicenseClient(stub.baseUrl()), manager)) {
            assertEquals(0, updater.runOnce());
            assertEquals(0, stub.catalogHits, "无 Key 不得发起任何请求");
        }
    }

    /** API-Server 打桩：GET /v1/catalog 输出单源、版本可变。 */
    private static final class StubApi implements AutoCloseable {
        private final HttpServer server;
        volatile int catalogHits;
        volatile String version = "2026.12.01-1";
        private String baseUrl;

        StubApi() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/v1/catalog", this::catalog);
            server.setExecutor(Executors.newSingleThreadExecutor());
            server.start();
            baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        }

        String baseUrl() {
            return baseUrl;
        }

        void bumpVersion() {
            version = "2026.12.03-1";
        }

        CatalogSource source() {
            return new CatalogSource("adblock-test", "测试拦截列表", "d",
                    "FREE", "BLACK", 0, version, "2026-12-01T00:00:00Z",
                    baseUrl + "/download/adblock-test");
        }

        private void catalog(HttpExchange exchange) throws IOException {
            catalogHits++;
            List<String> auth = exchange.getRequestHeaders().get("Authorization");
            if (auth == null || !auth.contains("Bearer k")) {
                exchange.sendResponseHeaders(401, -1);
                exchange.close();
                return;
            }
            String json = "{\"sources\":[{\"id\":\"adblock-test\",\"name\":\"测试拦截列表\","
                    + "\"description\":\"d\",\"requiredTier\":\"FREE\",\"listType\":\"BLACK\","
                    + "\"ruleCount\":0,\"version\":\"" + version + "\","
                    + "\"updatedAt\":\"2026-12-01T00:00:00Z\",\"downloadUrl\":\""
                    + baseUrl + "/download/adblock-test\"}]}";
            byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
            exchange.close();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}