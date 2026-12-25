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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 关闭态「逐字节零上报」实测断言与热生效静默在途测试。
 *
 * <p>四项零上报断言（逐字节回归）：</p>
 * <ol>
 *   <li>本地 HTTP 桩收到的请求数 = 0 且累计字节数 = 0；</li>
 *   <li>{@code data/instance.uuid} 不存在且设备码工厂调用次数 = 0（不生成设备码）；</li>
 *   <li>指标快照 Supplier 调用次数 = 0（不读取指标、不构造遥测载荷）；</li>
 *   <li>调度器未启动且活跃 {@code license-telemetry} 线程数 = 0。</li>
 * </ol>
 */
class TelemetryZeroUploadTest {

    @TempDir
    Path tempDir;

    private HttpServer server;
    private String baseUrl;
    private final AtomicInteger totalRequests = new AtomicInteger();
    private final AtomicInteger totalBytes = new AtomicInteger();
    private final AtomicInteger inFlight = new AtomicInteger();
    private volatile CountDownLatch requestArrived;
    private volatile long responseDelayMs;

    @BeforeEach
    void setUp() throws Exception {
        totalRequests.set(0);
        totalBytes.set(0);
        inFlight.set(0);
        responseDelayMs = 0L;
        requestArrived = new CountDownLatch(1);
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
        inFlight.incrementAndGet();
        try {
            byte[] body = exchange.getRequestBody().readAllBytes();
            totalRequests.incrementAndGet();
            totalBytes.addAndGet(body.length);
            requestArrived.countDown();
            if (responseDelayMs > 0L) {
                try {
                    Thread.sleep(responseDelayMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            byte[] response = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(202, response.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(response);
            }
        } finally {
            inFlight.decrementAndGet();
            exchange.close();
        }
    }

    private static long activeTelemetryThreads() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(Thread::isAlive)
                .filter(t -> "license-telemetry".equals(t.getName()))
                .count();
    }


    // Test scenario: 关闭态四项逐字节零上报断言（请求/字节/设备码/载荷/调度线程）
    @Test
    void disabledStateHasZeroUploadBytesAndNoArtifacts() throws Exception {
        Path dataDir = tempDir.resolve("data");
        LicenseSettingsStore store = new LicenseSettingsStore(dataDir);
        assertTrue(store.update("", false), "社区版一键关闭遥测");

        AtomicInteger uuidProviderCalls = new AtomicInteger();
        AtomicInteger snapshotCalls = new AtomicInteger();
        try (TelemetryReporter reporter = new TelemetryReporter(
                new ApiLicenseClient(baseUrl), store,
                () -> {
                    uuidProviderCalls.incrementAndGet();
                    return new InstanceUuidManager(dataDir);
                },
                () -> {
                    snapshotCalls.incrementAndGet();
                    return new TelemetryReporter.Snapshot(100L, 20L, 9.5d);
                }, "9.9.9")) {

            reporter.start();
            reporter.reportOnce();
            assertEquals(0, reporter.reportNowDetailed().status(), "关闭态立即上报应返回 0");

            // 断言 1：逐字节零上报
            assertEquals(0, totalRequests.get(), "关闭态不得发起任何 HTTP 请求");
            assertEquals(0, totalBytes.get(), "关闭态外发字节数必须为 0");
            // 断言 2：不生成设备码
            assertFalse(Files.exists(dataDir.resolve("instance.uuid")),
                    "关闭态不得生成 instance.uuid");
            assertEquals(0, uuidProviderCalls.get(), "关闭态不得调用设备码工厂");
            // 断言 3：不读指标快照、不构造遥测载荷
            assertEquals(0, snapshotCalls.get(), "关闭态不得读取指标快照或构造载荷");
            // 断言 4：零调度线程
            assertFalse(reporter.isStarted(), "关闭态不得创建周期调度器");
            assertEquals(0L, activeTelemetryThreads(),
                    "关闭态不得有活跃 license-telemetry 线程");
        }
    }

    // Test scenario: 热关闭在 PUT 返回前静默在途上报，返回后零在途、零新增请求
    @Test
    void hotDisableQuiescesInFlightUploadBeforeReturn() throws Exception {
        Path dataDir = tempDir.resolve("data");
        LicenseSettingsStore store = new LicenseSettingsStore(dataDir);
        assertTrue(store.update("", true));
        responseDelayMs = 400L;
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try (TelemetryReporter reporter = new TelemetryReporter(
                new ApiLicenseClient(baseUrl), store,
                () -> new InstanceUuidManager(dataDir),
                () -> new TelemetryReporter.Snapshot(1L, 0L, 0d), "9.9.9")) {

            reporter.start();
            assertTrue(reporter.isStarted());
            Future<?> inflight = pool.submit(() -> {
                try {
                    reporter.reportOnce();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            assertTrue(requestArrived.await(5, TimeUnit.SECONDS), "应先观察到在途上报");

            assertTrue(store.update("", false));
            reporter.applySettings();

            assertEquals(0, inFlight.get(), "热关闭返回前必须静默全部在途上报");
            assertEquals(1, totalRequests.get(), "热关闭前仅允许已在途的那一次请求");
            inflight.get(5, TimeUnit.SECONDS);
            assertFalse(reporter.isStarted());

            reporter.reportOnce();
            assertEquals(1, totalRequests.get(), "热关闭后不得新增任何请求");
        } finally {
            pool.shutdownNow();
        }
    }

    // Test scenario: 热开启后生成设备码并上报，再关闭时既有 instance.uuid 不删除
    @Test
    void hotEnableGeneratesDeviceCodeAndCloseKeepsExistingFile() throws Exception {
        Path dataDir = tempDir.resolve("data");
        LicenseSettingsStore store = new LicenseSettingsStore(dataDir);
        assertTrue(store.update("", false));
        AtomicInteger snapshotCalls = new AtomicInteger();
        try (TelemetryReporter reporter = new TelemetryReporter(
                new ApiLicenseClient(baseUrl), store,
                () -> new InstanceUuidManager(dataDir),
                () -> {
                    snapshotCalls.incrementAndGet();
                    return new TelemetryReporter.Snapshot(7L, 1L, 0.5d);
                }, "9.9.9")) {

            reporter.start();
            assertFalse(reporter.isStarted());
            assertTrue(store.update("", true));
            reporter.applySettings();
            assertTrue(reporter.isStarted(), "热开启应立即恢复周期调度");

            reporter.reportOnce();
            assertEquals(1, totalRequests.get());
            assertEquals(1, snapshotCalls.get());
            Path uuidFile = dataDir.resolve("instance.uuid");
            assertTrue(Files.isRegularFile(uuidFile), "开启态上报应生成设备码文件");

            assertTrue(store.update("", false));
            reporter.applySettings();
            reporter.reportOnce();
            assertEquals(1, totalRequests.get(), "再次关闭后不得上报");
            assertTrue(Files.isRegularFile(uuidFile), "关闭态不得删除既有 instance.uuid");
        }
    }
}