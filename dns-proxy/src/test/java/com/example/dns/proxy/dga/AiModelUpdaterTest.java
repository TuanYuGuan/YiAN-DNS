/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 */

package com.example.dns.proxy.dga;

import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link AiModelUpdater} 端到端单元测试（本地 HTTP 桩，不触真实网络）。
 *
 * <p>覆盖：哈希不匹配丢弃 / 解析异常回滚 / 并发仅一次 / SemVer 判定 / 连续断网降级 / 成功热替换。</p>
 */
class AiModelUpdaterTest {

    @TempDir
    Path aiDir;

    private Stub stub;
    private AtomicReference<CnnInferenceEngine> engineRef;
    private CnnInferenceEngine oldEngine;
    private AiModelUpdater updater;

    @BeforeAll
    static void requireRealWeights() {
        Assumptions.assumeTrue(TestModels.isAvailable(),
                "jar 不再内置真权重：需 -Dyian.test.modelDir 或 DeepLearning/Out-Data");
    }

    @BeforeEach
    void setUp() throws IOException {
        stub = new Stub();
        oldEngine = new CnnInferenceEngine(TestModels.loadReal());
        engineRef = new AtomicReference<>(oldEngine);
        updater = new AiModelUpdater(engineRef, () -> "test-api-key",
                stub.baseUrl(), aiDir, null, null, 24);
    }

    @AfterEach
    void tearDown() {
        if (updater != null) {
            updater.close();
        }
        if (stub != null) {
            stub.close();
        }
    }

    @Test
    void hashMismatchDiscardsFileAndKeepsOldModel() {
        stub.shaOverride = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        updater.check();
        assertSame(oldEngine, engineRef.get(), "哈希不符必须丢弃新文件并保留旧模型");
        assertNull(updater.localVersion(), "未成功更新时本地版本应保持为空");
        assertTrue(Files.notExists(aiDir.resolve("dga_cnn_model.json")), "哈希不符不得落盘正式模型");
    }

    @Test
    void parseFailureRollsBackAndKeepsServiceUsable() throws IOException {
        // 服务端返回“哈希/长度均正确”但内容非法的模型 → 解析阶段抛异常 → 回滚
        stub.modelBytes = "{ this is definitely not a valid model !!! }".getBytes(StandardCharsets.UTF_8);
        updater.check();
        assertSame(oldEngine, engineRef.get(), "解析失败必须自动回滚保留旧模型，服务不中断");
        assertNull(updater.localVersion());
        // 旧引擎仍可正常推理（服务可用）
        assertTrue(oldEngine.predict("www.example.com") >= 0.0f);
    }

    @Test
    void concurrentTriggersExecuteOnlyOnce() throws Exception {
        stub.latestDelayMs = 500L; // 拉大窗口，确保后到者命中 CAS 失败
        stub.modelBytes = TestModels.readModelBytes();
        CyclicBarrier barrier = new CyclicBarrier(3);
        Thread[] threads = new Thread[3];
        for (int i = 0; i < threads.length; i++) {
            threads[i] = new Thread(() -> {
                try {
                    barrier.await();
                } catch (Exception ignored) {
                    // 屏障中断：直接执行
                }
                updater.check();
            });
            threads[i].start();
        }
        for (Thread thread : threads) {
            thread.join(5000);
        }
        assertEquals(1, stub.latestHits, "3 个并发触发只应有 1 个真正发起检查");
    }

    @Test
    void semanticVersionNewerJudgementIsNumeric() {
        assertTrue(AiModelUpdater.isNewer("v1.10.0", "v1.9.0"), "v1.10.0 应判定为更新");
        assertTrue(!AiModelUpdater.isNewer("v1.9.0", "v1.10.0"), "v1.9.0 不应判定为更新");
        assertTrue(!AiModelUpdater.isNewer("v1.0.1", "v1.0.1"), "同版本不应更新");
        assertTrue(AiModelUpdater.isNewer("v1.0.1", null), "本地无版本视为需更新");
    }

    @Test
    void repeatedOfflineDegradesGracefully() {
        stub.latestStatus = 503;
        for (int i = 0; i < 5; i++) {
            updater.check(); // 不得抛出
        }
        assertSame(oldEngine, engineRef.get(), "连续断网必须保留旧模型继续服务");
        assertEquals(3, stub.latestHits,
                "连续 3 次失败后进入 12 小时暂停，第 4/5 次不再发起网络请求");
        assertTrue(oldEngine.predict("test.example.com") >= 0.0f, "降级后旧引擎仍可用");
    }

    @Test
    void successfulUpdateHotSwapsEngineAndPersists() throws IOException {
        stub.modelBytes = TestModels.readModelBytes();
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        AiModelUpdater successUpdater = new AiModelUpdater(engineRef, () -> "test-api-key",
                stub.baseUrl(), aiDir, null, metrics, 24);
        try {
            successUpdater.check();
            assertNotSame(oldEngine, engineRef.get(), "成功更新必须热替换引擎实例");
            assertEquals("v1.0.1", successUpdater.localVersion());
            assertTrue(Files.isRegularFile(aiDir.resolve("dga_cnn_model.json")), "正式模型文件应已原子落盘");
            assertTrue(Files.isRegularFile(aiDir.resolve("ai-model-meta.json")), "本地版本记录应已写入");
            assertEquals(1L, metrics.getCounterValue("ai.model.update.success"));
        } finally {
            successUpdater.close();
        }
    }

    /** 强制回滚：本地 v1.0.2，云端 latest v1.0.1 + forceUpdate=true → 跳门槛降级热替换。 */
    @Test
    void forceUpdateRollbackBypassesGateAndSwapsEngine() throws IOException {
        stub.modelBytes = TestModels.readModelBytes();
        // 1) 先正常升级到 v1.0.2
        stub.latestVersion = "v1.0.2";
        updater.check();
        assertEquals("v1.0.2", updater.localVersion(), "前置：应已正常升级至 v1.0.2");
        int hitsAfterUpgrade = stub.latestHits;

        // 2) 云端回滚指针到 v1.0.1 并携带 forceUpdate：常规比较本应拒绝，必须仍然执行
        stub.latestVersion = "v1.0.1";
        stub.forceUpdate = true;
        updater.check();
        assertEquals("v1.0.1", updater.localVersion(),
                "forceUpdate=true 且目标低于本地：跳过 SemVer 门槛直接回退");
        assertTrue(stub.latestHits > hitsAfterUpgrade, "回滚检查应真实发起 latest 请求");
        assertNotNull(engineRef.get(), "回退后引擎必须完成热替换仍可推理");
        assertTrue(engineRef.get().predict("test.example.com") >= 0.0f);
    }

    /** 低于本地但无 forceUpdate：常规门槛阻断，绝不静默降级。 */
    @Test
    void lowerVersionWithoutForceUpdateNeverDowngrades() throws IOException {
        stub.modelBytes = TestModels.readModelBytes();
        stub.latestVersion = "v1.0.2";
        updater.check();
        assertEquals("v1.0.2", updater.localVersion());
        CnnInferenceEngine upgraded = engineRef.get();

        stub.latestVersion = "v1.0.1";
        stub.forceUpdate = false;
        updater.check();
        assertEquals("v1.0.2", updater.localVersion(),
                "无强制指令时云端更低版本必须被忽略（防误降级）");
        assertSame(upgraded, engineRef.get(), "引擎不得被替换");
    }

    /** 回滚判定纯函数：仅“目标严格低于本地”成立；等值/更高/本地缺失均 false。 */
    @Test
    void rollbackTargetJudgement() {
        assertTrue(AiModelUpdater.isRollbackTarget("v1.0.1", "v1.0.2"));
        assertTrue(AiModelUpdater.isRollbackTarget("v1.9.0", "v1.10.0"),
                "必须按数值段比较（v1.9.0 低于 v1.10.0）");
        assertTrue(!AiModelUpdater.isRollbackTarget("v1.0.2", "v1.0.1"));
        assertTrue(!AiModelUpdater.isRollbackTarget("v1.0.1", "v1.0.1"));
        assertTrue(!AiModelUpdater.isRollbackTarget("v1.0.1", null));
        assertTrue(!AiModelUpdater.isRollbackTarget("bogus", "v1.0.2"));
    }

    /** 指定版本模式：pinned=v1.2.0 时不经 latest，直接按云端列表元数据下载应用。 */
    @Test
    void pinnedVersionAppliesExplicitCloudVersion() throws IOException {
        stub.modelBytes = TestModels.readModelBytes();
        stub.latestVersion = "v1.0.1";
        updater.check();
        assertEquals("v1.0.1", updater.localVersion(), "前置：auto 模式应先同步 latest");
        int downloadsBefore = stub.downloadHits;

        updater.setPinnedVersion("v1.2.0");
        assertEquals("v1.2.0", updater.pinnedVersion());
        updater.check();
        assertEquals("v1.2.0", updater.localVersion(),
                "运维显式选择 v1.2.0：即使 latest 指向别处也必须应用该版本");
        assertTrue(stub.downloadHits > downloadsBefore, "应用指定版本应触发下载");
        assertTrue(stub.versionHits > 0, "指定版本模式经 /versions 取元数据");
        assertNotNull(engineRef.get());
    }

    /** 指定版本在云端不存在：保留当前引擎，保守不动。 */
    @Test
    void pinnedMissingVersionKeepsCurrentEngine() throws IOException {
        stub.modelBytes = TestModels.readModelBytes();
        stub.latestVersion = "v1.0.1";
        updater.check();
        CnnInferenceEngine applied = engineRef.get();
        int downloadsBefore = stub.downloadHits;

        updater.setPinnedVersion("v9.9.9");
        updater.check();
        assertEquals("v1.0.1", updater.localVersion(), "不存在的指定版本不得改动本地");
        assertSame(applied, engineRef.get());
        assertEquals(downloadsBefore, stub.downloadHits, "找不到目标版本严禁发起下载");
    }

    /** auto 模式回切后恢复“严格大于”门槛语义（pinned 不污染 auto 通道）。 */
    @Test
    void autoModeRestoresAfterPinnedCleared() throws IOException {
        stub.modelBytes = TestModels.readModelBytes();
        stub.latestVersion = "v1.0.1";
        updater.check();

        updater.setPinnedVersion("auto");
        stub.latestVersion = "v0.9.0"; // 更低的 latest：auto 必须拒绝
        updater.check();
        assertEquals("v1.0.1", updater.localVersion(),
                "auto 模式下低于本地的 latest 不应用（区别于 pinned 显式选择）");
    }

    /** 列表解析：对象数组逐条解析，缺 version 的畸形条目跳过，非法输入空表。 */
    @Test
    void parseVersionListSplitsObjectsAndSkipsMalformed() {
        java.util.List<AiModelMeta> list = AiModelMeta.parseVersionList(
                "{\"versions\":[{\"version\":\"v1.0.2\",\"sizeBytes\":5,\"sha256\":\"ab\"},"
                        + "{\"bogus\":1},"
                        + "{\"version\":\"v1.10.0\",\"sizeBytes\":7}]}");
        assertEquals(2, list.size());
        assertEquals("v1.0.2", list.get(0).version());
        assertEquals(5L, list.get(0).sizeBytes());
        assertEquals("v1.10.0", list.get(1).version());
        assertTrue(AiModelMeta.parseVersionList(null).isEmpty());
        assertTrue(AiModelMeta.parseVersionList("no json here").isEmpty());
        // 裸数组形态（无 versions 包装键）同样支持
        assertEquals(1, AiModelMeta.parseVersionList(
                "[{\"version\":\"v2.0.0\"}]").size());
    }

    /** 回归锁（v1.1.5-Beta2 纯云端下发）：初始空引擎引用允许构造 updater，
     *  首次命中即把引擎 set 进共享引用（网关层用它挂载 handler 的链路免死锁）。 */
    @Test
    void initialEmptyEngineRefIsAcceptedAndHotLoadedOnFirstHit() throws IOException {
        AtomicReference<CnnInferenceEngine> freshRef = new AtomicReference<>(null);
        AiModelUpdater fresh = new AiModelUpdater(freshRef, () -> "test-api-key",
                stub.baseUrl(), aiDir, null, null, 24);
        try {
            fresh.check();
            assertNotNull(freshRef.get(), "无初始引擎也必须能在云端命中后热装载");
            assertTrue(freshRef.get().predict("www.example.com") >= 0.0f);
            assertEquals("v1.0.1", fresh.localVersion());
        } finally {
            fresh.close();
        }
    }

    // ---------------- 测试支撑 ----------------


    private static String sha256Hex(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(data);
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** 极简 API-Server 桩：latest + download。 */
    private static final class Stub implements AutoCloseable {
        private final HttpServer server;
        volatile int latestHits;
        volatile int latestStatus = 200;
        volatile long latestDelayMs;
        volatile String shaOverride;
        volatile byte[] modelBytes;
        volatile byte[] metaBytes;
        /** latest 返回的版本号（回滚用例先升后降） */
        volatile String latestVersion = "v1.0.1";
        /** latest 是否携带强制回滚标记 */
        volatile boolean forceUpdate;
        /** /versions 端点响应体（null=按 modelBytes 自动生成三版本表） */
        volatile String versionsJson;
        /** 版本列表与文件下载请求计数 */
        volatile int versionHits;
        volatile int downloadHits;

        Stub() throws IOException {
            this.modelBytes = TestModels.readModelBytes();
            this.metaBytes = TestModels.readMetaBytes();
            this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            this.server.createContext("/", this::handle);
            this.server.setExecutor(Executors.newCachedThreadPool());
            this.server.start();
        }

        String baseUrl() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        private void handle(HttpExchange exchange) throws IOException {
            String path = exchange.getRequestURI().getPath();
            try {
                if (path.endsWith("/latest")) {
                    latestHits++;
                    if (latestDelayMs > 0) {
                        try {
                            Thread.sleep(latestDelayMs);
                        } catch (InterruptedException interrupted) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    if (latestStatus != 200) {
                        write(exchange, latestStatus, "{}".getBytes(StandardCharsets.UTF_8));
                        return;
                    }
                    String sha = shaOverride != null ? shaOverride : sha256Hex(modelBytes);
                    String json = "{\"version\":\"" + latestVersion + "\","
                            + "\"releaseDate\":\"2026-12-02\","
                            + "\"accuracy\":0.9,\"sha256\":\"" + sha + "\","
                            + "\"sizeBytes\":" + modelBytes.length + ","
                            + "\"forceUpdate\":" + forceUpdate + ","
                            + "\"modelFile\":\"dga_cnn_model.json\",\"metaFile\":\"model_meta.txt\","
                            + "\"downloadUrl\":\"/api/v1/ai/model/download/" + latestVersion + "\"}";
                    write(exchange, 200, json.getBytes(StandardCharsets.UTF_8));
                    return;
                }
                if (path.endsWith("/versions")) {
                    versionHits++;
                    String sha = shaOverride != null ? shaOverride : sha256Hex(modelBytes);
                    String json = versionsJson != null ? versionsJson
                            : "{\"versions\":["
                                    + "{\"version\":\"v1.0.1\",\"releaseDate\":\"2026-12-01\","
                                    + "\"accuracy\":0.9,\"sizeBytes\":" + modelBytes.length + ","
                                    + "\"modelFile\":\"dga_cnn_model.json\","
                                    + "\"metaFile\":\"model_meta.txt\",\"sha256\":\"" + sha + "\"},"
                                    + "{\"version\":\"v1.2.0\",\"releaseDate\":\"2026-12-02\","
                                    + "\"accuracy\":0.93,\"sizeBytes\":" + modelBytes.length + ","
                                    + "\"modelFile\":\"dga_cnn_model.json\","
                                    + "\"metaFile\":\"model_meta.txt\",\"sha256\":\"" + sha + "\","
                                    + "\"latest\":true}]}";
                    write(exchange, 200, json.getBytes(StandardCharsets.UTF_8));
                    return;
                }
                if (path.contains("/download/")) {
                    downloadHits++;
                    String query = exchange.getRequestURI().getQuery();
                    boolean wantMeta = query != null && query.contains("model_meta.txt");
                    write(exchange, 200, wantMeta ? metaBytes : modelBytes);
                    return;
                }
                write(exchange, 404, "{}".getBytes(StandardCharsets.UTF_8));
            } finally {
                exchange.close();
            }
        }

        private static void write(HttpExchange exchange, int status, byte[] body) throws IOException {
            exchange.sendResponseHeaders(status, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}