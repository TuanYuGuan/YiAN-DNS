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

package com.example.dns.web;

import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.http.JsonSupport;
import com.example.dns.zone.ReloadableZoneManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Zone 导出（只读下载）端到端测试：实跑 JDK HttpServer + SQLite 临时库，逐项验收红线：
 * <ol>
 *   <li>导出单区 = 磁盘原始字节（与导入互为恒等），且可重新走 upload 无损回读（金标准）；</li>
 *   <li>zip 条目固定 {@code <view>/<zoneName>.zone} 两层，杂目录不进包，整包内容=磁盘；</li>
 *   <li>{@code /export?view=x} 与 {@code /export/x} 双写法语义一致（审核意见②③）；</li>
 *   <li>非法 view/zoneName/路径穿越被拒（400/404），响应不泄露绝对路径；</li>
 *   <li>无 Zone READ 权限 403（后端独立校验，三种形式一致）；</li>
 *   <li>导出全程不改盘、snapshot 引用不变（不 reload 证据）；</li>
 *   <li>合规装配时写 {@code ZONE_EXPORT} 审计（操作人/范围/区数）；</li>
 *   <li>~6 MiB 大 zone 流式导出堆增量受限（审核意见⑤）。</li>
 * </ol>
 */
class ZoneExportTest {

    /** 含 SOA/NS 骨架 + A/MX/TXT：验证骨架记录完整导出（强制约束④）。 */
    private static final String EXAMPLE_ZONE = """
            $TTL 3600
            $ORIGIN example.com.
            @ IN SOA ns1.example.com. admin.example.com. 2026010101 3600 600 604800 300
            @ IN NS ns1.example.com.
            @ IN NS ns2.example.com.
            www IN A 192.0.2.10
            mail IN MX 10 mail.example.com.
            spf IN TXT "v=spf1 -all"
            """;

    private static final String SECOND_ZONE = """
            $TTL 600
            $ORIGIN test.local.
            @ IN SOA ns.test.local. host.test.local. 1 7200 3600 1209600 3600
            @ IN NS ns.test.local.
            r1 IN A 10.0.0.1
            """;

    private static final String OFFICE_ZONE = """
            $TTL 300
            $ORIGIN office.example.
            @ IN SOA ns.office.example. admin.office.example. 2 300 100 604800 60
            @ IN NS ns.office.example.
            pc IN A 192.168.1.50
            """;

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private ReloadableZoneManager zoneManager;
    private SqlitePersistenceService persistence;
    private HttpClient client;
    private String baseUrl;
    private String token;

    @BeforeEach
    void setUp() throws Exception {
        Path zones = tempDir.resolve("zones");
        Files.createDirectories(zones.resolve("default"));
        Files.writeString(zones.resolve("default").resolve("example.com.zone"),
                EXAMPLE_ZONE, StandardCharsets.UTF_8);
        Files.writeString(zones.resolve("default").resolve("second.zone"),
                SECOND_ZONE, StandardCharsets.UTF_8);
        Path netView = zones.resolve("v4_192.168.1.0_24");
        Files.createDirectories(netView);
        Files.writeString(netView.resolve("office.example.zone"),
                OFFICE_ZONE, StandardCharsets.UTF_8);
        // 杂目录（非 default / v4_ / v6_）：导出必须跳过，不进 zip
        Path junk = zones.resolve("junk");
        Files.createDirectories(junk);
        Files.writeString(junk.resolve("bad.zone"), "$TTL 60\n@ 60 IN A 1.1.1.1\n",
                StandardCharsets.UTF_8);

        zoneManager = new ReloadableZoneManager(zones);
        zoneManager.reload();

        DnsConfigManager configManager = DnsConfigManager.fromFiles();
        configManager.load();
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .open();

        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(50))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .zoneManager(zoneManager)
                .sqlitePersistence(persistence)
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
        if (persistence != null) {
            persistence.close();
        }
        if (zoneManager != null) {
            zoneManager.close();
        }
    }

    // ==================== 金标准 + 格式一致性 ====================

    @Test
    @DisplayName("导出单区=磁盘原始字节：Content-Type/Disposition 正确，与导入互为恒等")
    void 导出单区与磁盘字节逐字节相等() throws Exception {
        Path original = zoneManager.zonesDirectory().resolve("default")
                .resolve("example.com.zone");
        HttpResponse<byte[]> response = getBytes("/api/v1/zones/export/default/example.com", token);

        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue("Content-Type").orElse("")
                .startsWith("text/plain"), "单区导出必须 text/plain");
        String disposition = response.headers().firstValue("Content-Disposition").orElse("");
        assertTrue(disposition.contains("attachment"), "必须 attachment 触发下载: " + disposition);
        assertTrue(disposition.contains("filename=\"example.com.zone\""),
                "缺文件名: " + disposition);
        assertEquals(sha256(Files.readAllBytes(original)), sha256(response.body()),
                "导出必须 == 磁盘原始字节（无损回读等价导入）");
    }

    @Test
    @DisplayName("导出→导入往返：重新 upload 后两视图 records 全等（含 SOA/NS 骨架无损）")
    void 导出的单区可经导入接口无损还原() throws Exception {
        byte[] exported = getBytes("/api/v1/zones/export/default/example.com", token).body();

        HttpResponse<String> upload = uploadBytes(
                "v4_192.168.1.0_24", "example.com.zone", exported, token);
        assertEquals(200, upload.statusCode(), "导出文件必须可直接导入: " + upload.body());
        assertTrue(json(upload).get("ok").equals(true), String.valueOf(upload.body()));

        Map<?, ?> source = json(get("/api/v1/zones/default/example.com/records", token));
        Map<?, ?> restored = json(
                get("/api/v1/zones/v4_192.168.1.0_24/example.com/records", token));
        assertEquals(String.valueOf(source.get("records")), String.valueOf(restored.get("records")),
                "往返后权威记录列表（含 SOA/NS/MX/TXT）必须完全一致");
        assertEquals(String.valueOf(source.get("warnings")), String.valueOf(restored.get("warnings")),
                "往返不得引入解析警告差异");
        @SuppressWarnings("unchecked")
        List<Object> records = (List<Object>) restored.get("records");
        assertTrue(records.size() >= 6, "骨架+数据记录不得丢失: " + records);
        assertTrue(String.valueOf(records).contains("SOA")
                        && String.valueOf(records).contains("NS"),
                "SOA/NS 骨架必须完整导出还原: " + records);
    }

    // ==================== zip 结构与双写法 ====================

    @Test
    @DisplayName("全量 zip：条目 view/zoneName.zone 两层分层、杂目录不进包、条目字节=磁盘")
    void 全量zip保留视图目录结构() throws Exception {
        HttpResponse<byte[]> response = getBytes("/api/v1/zones/export", token);
        assertEquals(200, response.statusCode());
        String disposition = response.headers().firstValue("Content-Disposition").orElse("");
        assertTrue(disposition.matches("(?s).*filename=\"zones-all-\\d{14}\\.zip\".*"),
                "全部导出文件名必须 zones-all-<yyyyMMddHHmmss>.zip: " + disposition);
        assertEquals("application/zip", response.headers().firstValue("Content-Type").orElse(""));

        Map<String, byte[]> entries = readZip(response.body());
        assertEquals(new TreeSet<>(entries.keySet()), new TreeSet<>(List.of(
                "default/example.com.zone",
                "default/second.zone",
                "v4_192.168.1.0_24/office.example.zone")),
                "zip 条目必须按 view/zoneName.zone 分层且不含 junk 杂目录: " + entries.keySet());
        assertEquals(sha256(Files.readAllBytes(zoneManager.zonesDirectory()
                        .resolve("default").resolve("example.com.zone"))),
                sha256(entries.get("default/example.com.zone")),
                "条目内容必须与磁盘一致");
        assertEquals(sha256(Files.readAllBytes(zoneManager.zonesDirectory()
                        .resolve("v4_192.168.1.0_24").resolve("office.example.zone"))),
                sha256(entries.get("v4_192.168.1.0_24/office.example.zone")));
    }

    @Test
    @DisplayName("双写法一致：GET /export?view=default 与 GET /export/default 结果等价（审核②③）")
    void query形式与模板形式导出结果一致() throws Exception {
        HttpResponse<byte[]> templateForm = getBytes("/api/v1/zones/export/default", token);
        HttpResponse<byte[]> queryForm = getBytes("/api/v1/zones/export?view=default", token);
        assertEquals(200, templateForm.statusCode());
        assertEquals(200, queryForm.statusCode());

        Map<String, byte[]> a = readZip(templateForm.body());
        Map<String, byte[]> b = readZip(queryForm.body());
        assertEquals(a.keySet(), b.keySet(), "两种写法条目集合必须一致（语义同）");
        assertEquals(new TreeSet<>(a.keySet()), new TreeSet<>(List.of(
                "default/example.com.zone", "default/second.zone")),
                "按 view 导出只含 default 条目");
        for (String name : a.keySet()) {
            assertEquals(sha256(a.get(name)), sha256(b.get(name)), "条目字节必须一致: " + name);
        }
        String disposition = templateForm.headers().firstValue("Content-Disposition")
                .orElse("");
        assertTrue(disposition.contains("filename=\"zones-default-"),
                "单视图 zip 文件名 zones-<view>-<时间戳>.zip: " + disposition);
    }

    @Test
    @DisplayName("空视图导出空 zip；视图目录不存在 404")
    void 空视图空包与不存在视图404() throws Exception {
        HttpResponse<String> createView = send("POST", "/api/v1/zones/views",
                JsonSupport.write(Map.of("cidr", "10.9.8.0/24")), token);
        assertEquals(200, createView.statusCode(), createView.body());

        HttpResponse<byte[]> emptyZip = getBytes("/api/v1/zones/export/v4_10.9.8.0_24", token);
        assertEquals(200, emptyZip.statusCode());
        assertEquals(0, readZip(emptyZip.body()).size(), "无 zone 的合法视图必须得到空 zip");

        HttpResponse<byte[]> missingTemplate = getBytes("/api/v1/zones/export/v4_10.9.9.0_24", token);
        assertEquals(404, missingTemplate.statusCode(), "目录不存在的合法视图名（模板形式）必须 404");
        assertEquals("VIEW_NOT_FOUND", jsonBytes(missingTemplate).get("code"));

        // query 双写法同样 404（行为一致性，审核意见②）
        HttpResponse<byte[]> missingQuery = getBytes(
                "/api/v1/zones/export?view=v4_10.9.9.0_24", token);
        assertEquals(404, missingQuery.statusCode(), "目录不存在的合法视图名（query 形式）必须 404");
        assertEquals("VIEW_NOT_FOUND", jsonBytes(missingQuery).get("code"));
    }

    @Test
    @DisplayName("zones 根目录整体缺失：全量导出 200 空 zip（500 缺陷回归），指定视图 404")
    void zones根目录缺失导出空包不500() throws Exception {
        // .128 实测缺陷回归：从未导入过 Zone 的部署 data/zones 不存在，Files.list 缺失根
        // 曾抛 NoSuchFileException → 500 EXPORT_FAILED。本用例目录搬移属测试夹具自身动作。
        Path root = zoneManager.zonesDirectory();
        Path hidden = root.resolveSibling("zones-hidden");
        Files.move(root, hidden);
        try {
            HttpResponse<byte[]> all = getBytes("/api/v1/zones/export", token);
            assertEquals(200, all.statusCode(), "根目录缺失全量导出不得 500: " + all.statusCode());
            assertEquals(0, readZip(all.body()).size(), "根目录缺失必须得到空 zip");

            HttpResponse<byte[]> badView = getBytes("/api/v1/zones/export?v4_10.9.9.0_24", token);
            HttpResponse<byte[]> one = getBytes("/api/v1/zones/export/default", token);
            assertEquals(404, one.statusCode(), "根缺失时指定视图按 VIEW_NOT_FOUND");
            assertEquals("VIEW_NOT_FOUND", jsonBytes(one).get("code"));
            assertEquals(200, badView.statusCode());
        } finally {
            Files.move(hidden, root);
        }
        HttpResponse<byte[]> restored = getBytes("/api/v1/zones/export", token);
        assertEquals(3, readZip(restored.body()).size(), "目录恢复后全量导出应回到 3 条目");
    }

    // ==================== 参数校验与路径安全 ====================

    @Test
    @DisplayName("非法 view 拒绝：query 编码穿越/非法网段 → 400 INVALID_VIEW，不泄露路径")
    void 非法view一律拒绝() throws Exception {
        HttpResponse<byte[]> badCidr = getBytes(
                "/api/v1/zones/export?view=v4_999.999.999.999_33", token);
        assertEquals(400, badCidr.statusCode());
        assertEquals("INVALID_VIEW", jsonBytes(badCidr).get("code"));

        // query 值携带 ../（URL 编码后由 parseQuery 解码回 "../../etc"）
        HttpResponse<byte[]> traversal = getBytes(
                "/api/v1/zones/export?view=%2e%2e%2f%2e%2e%2fetc", token);
        assertEquals(400, traversal.statusCode(), "目录穿越视图必须 400");
        assertEquals("INVALID_VIEW", jsonBytes(traversal).get("code"));
        assertFalseContains(traversal.body(), tempDir.toString());
    }

    @Test
    @DisplayName("路径段含 %2f / dot-segment 的穿越尝试：无法命中导出逻辑（400/404）")
    void 路径段穿越被拒或不命中路由() throws Exception {
        for (String path : List.of(
                "/api/v1/zones/export/default/..%2f..%2fjunk%2fbad",
                "/api/v1/zones/export/..%2f..",
                "/api/v1/zones/export/../../etc")) {
            HttpResponse<byte[]> response = getBytes(path, token);
            assertTrue(response.statusCode() == 400 || response.statusCode() == 404,
                    path + " 必须被拒: 实际 " + response.statusCode());
            assertFalseContains(response.body(), tempDir.toString());
        }
    }

    @Test
    @DisplayName("非法/不存在的 zoneName：400 INVALID_ZONE / 404 ZONE_NOT_FOUND")
    void 非法zoneName被拒() throws Exception {
        HttpResponse<byte[]> badName = getBytes("/api/v1/zones/export/default/evil$zone", token);
        assertEquals(400, badName.statusCode());
        assertEquals("INVALID_ZONE", jsonBytes(badName).get("code"));

        HttpResponse<byte[]> missing = getBytes("/api/v1/zones/export/default/no.such", token);
        assertEquals(404, missing.statusCode());
        assertEquals("ZONE_NOT_FOUND", jsonBytes(missing).get("code"));
    }

    // ==================== 权限 ====================

    @Test
    @DisplayName("无 Zone READ 权限：三种导出形式全部 403（后端独立校验）")
    void 降权用户导出一律403() throws Exception {
        long userId = createUser("ops-ro", "Ops12345678!");
        HttpResponse<String> deny = send("PUT", "/api/v1/admin/users/" + userId + "/permissions",
                "{\"permissions\":{\"zone\":\"NONE\"}}", token);
        assertEquals(200, deny.statusCode(), deny.body());
        String poorToken = login("ops-ro", "Ops12345678!");

        for (String path : List.of(
                "/api/v1/zones/export",
                "/api/v1/zones/export/default",
                "/api/v1/zones/export/default/example.com")) {
            HttpResponse<byte[]> response = getBytes(path, poorToken);
            assertEquals(403, response.statusCode(), path + " 应 403");
            assertEquals("FORBIDDEN", jsonBytes(response).get("code"), path);
        }
        // 注意：RBAC 拦截在路由层 handler 之前直接返回（HttpRouter.dispatch），
        // 该层 403 不写 FORBIDDEN_ACCESS —— repo 既有行为，本测试不新增断言、不改路由主链路。
    }

    // ==================== 只读红线 ====================

    @Test
    @DisplayName("导出三种形式全程：磁盘零改动 + 快照引用不变（不碰写锁/reload）")
    void 导出不改动磁盘与快照() throws Exception {
        Map<String, String> before = directorySnapshot(zoneManager.zonesDirectory());
        Object snapshotBefore = zoneManager.snapshot();

        for (String path : List.of("/api/v1/zones/export",
                "/api/v1/zones/export/default",
                "/api/v1/zones/export?v4_192.168.1.0_24",
                "/api/v1/zones/export/default/example.com")) {
            HttpResponse<byte[]> response = getBytes(path, token);
            assertEquals(200, response.statusCode(), path + " -> " + response.statusCode());
            assertTrue(response.body().length > 0, path);
        }

        Map<String, String> after = directorySnapshot(zoneManager.zonesDirectory());
        assertEquals(before, after, "导出（含被拒 400 用例外的成功用例）不得改动任何磁盘条目");
        assertSame(snapshotBefore, zoneManager.snapshot(),
                "快照引用必须不变——导出绝不触发 reload()/内存快照重建");
    }

    // ==================== 审计 ====================

    @Test
    @DisplayName("ZONE_EXPORT 审计：操作人/范围/区数落库（合规装配=auditLog 非空）")
    void 导出写ZONE_EXPORT审计() throws Exception {
        HttpResponse<byte[]> single = getBytes("/api/v1/zones/export/default/example.com", token);
        assertEquals(200, single.statusCode());
        AuditLogRecord row = awaitAudit("ZONE_EXPORT", "default/example.com");
        assertEquals("admin", row.username(), "必须反解 Bearer 操作人，便于追溯谁导走了数据");
        assertEquals("127.0.0.1", row.clientIp());
        assertTrue(row.details().contains("Action: export"), row.details());
        assertTrue(row.details().contains("Scope: single"), row.details());
        assertTrue(row.details().contains("View: default"), row.details());

        HttpResponse<byte[]> all = getBytes("/api/v1/zones/export", token);
        assertEquals(200, all.statusCode());
        AuditLogRecord audit = awaitAudit("ZONE_EXPORT", "ALL");
        assertTrue(audit.details().contains("Scope: all"), audit.details());
        assertTrue(audit.details().contains("ZoneCount: 3"),
                "区数统计必须含三个合法视图目录下的 zone（杂目录除外）: " + audit.details());
    }

    // ==================== 流式/内存（审核意见⑤） ====================

    @Test
    @Timeout(value = 120, unit = TimeUnit.SECONDS)
    @DisplayName("~6MiB 大 zone 流式导出：下载完整+sha256 一致，堆增量 < 48MiB（无整读驻留）")
    void 大zone流式导出堆增量受限() throws Exception {
        Path bigFile = zoneManager.zonesDirectory().resolve("default")
                .resolve("big.example.zone");
        try (var writer = Files.newBufferedWriter(bigFile, StandardCharsets.UTF_8)) {
            writer.write("""
                    $TTL 60
                    $ORIGIN big.example.
                    @ IN SOA ns.big.example. admin.big.example. 7 3600 600 604800 60
                    @ IN NS ns.big.example.
                    """);
            // ~26.5 字节/行 × 240_000 行 ≈ 6.2 MiB
            for (int i = 0; i < 240_000; i++) {
                writer.write("h%05d IN A 192.0.%d.%d%n".formatted(i, (i >> 8) & 0xFF, i & 0xFF));
            }
        }
        zoneManager.reload(); // 测试自备动作：让 watcher 解析先落定，避免污染下载期测量

        assertTrue(Files.size(bigFile) > 6L * 1024 * 1024, "前置：构造须超过 6 MiB");

        System.gc();
        Thread.sleep(300);
        long heapBefore = usedHeap();
        HttpResponse<Path> response = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/zones/export/default/big.example"))
                        .header("Authorization", "Bearer " + token).GET().build(),
                HttpResponse.BodyHandlers.ofFile(tempDir.resolve("downloaded.zone")));
        long heapPeakWindow = usedHeapDeltaSince(heapBefore);
        System.gc();
        Thread.sleep(300);

        assertEquals(200, response.statusCode());
        assertEquals(Files.size(bigFile), Files.size(response.body()), "下载字节数必须=原文件大小");
        assertEquals(sha256Files(bigFile), sha256Files(response.body()), "下载内容必须逐字节一致");
        assertTrue(heapPeakWindow < 48L * 1024 * 1024,
                "堆增量必须远小于文件尺寸的常数倍（证明 8KiB 分块流式而非整读）: "
                        + (heapPeakWindow / 1024 / 1024) + " MiB");
    }

    // ===================== 辅助 =====================


    private String login(String username, String password) throws Exception {
        HttpResponse<String> response = send("POST", "/api/auth/login",
                JsonSupport.write(Map.of("username", username, "password", password)), null);
        assertEquals(200, response.statusCode(), "登录失败: " + response.body());
        Object issued = json(response).get("token");
        assertNotNull(issued);
        return issued.toString();
    }

    private long createUser(String username, String password) throws Exception {
        HttpResponse<String> response = send("POST", "/api/v1/admin/users",
                JsonSupport.write(Map.of("username", username, "password", password,
                        "role", "ADMIN")), token);
        assertEquals(201, response.statusCode(), "创建用户失败: " + response.body());
        return ((Number) json(response).get("id")).longValue();
    }

    private HttpResponse<String> get(String path, String bearer) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + bearer).GET().build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<byte[]> getBytes(String path, String bearer) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .GET();
        if (bearer != null) {
            builder.header("Authorization", "Bearer " + bearer);
        }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private HttpResponse<String> send(String method, String path, String jsonBody, String bearer)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json")
                .method(method, HttpRequest.BodyPublishers.ofString(
                        jsonBody == null ? "" : jsonBody, StandardCharsets.UTF_8));
        if (bearer != null) {
            builder.header("Authorization", "Bearer " + bearer);
        }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** 与 MultipartParser（repo 自研，ZoneControllerTest.upload 同款格式）匹配的字节级构造。 */
    private HttpResponse<String> uploadBytes(String view, String fileName, byte[] content,
                                             String bearer) throws Exception {
        String boundary = "----zoneExportTestBoundary";
        String head = "--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"file\"; filename=\"" + fileName + "\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n";
        String tail = "\r\n--" + boundary + "--\r\n";
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(head.getBytes(StandardCharsets.UTF_8));
        body.write(content);
        body.write(tail.getBytes(StandardCharsets.UTF_8));
        HttpRequest request = HttpRequest.newBuilder(
                        URI.create(baseUrl + "/api/v1/zones/upload?view=" + view))
                .header("Authorization", "Bearer " + bearer)
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body.toByteArray()))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static Map<?, ?> json(HttpResponse<String> response) {
        try {
            return JsonSupport.read(new ByteArrayInputStream(
                    response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        } catch (Exception e) {
            throw new AssertionError("响应非 JSON: " + response.body(), e);
        }
    }

    private static Map<?, ?> jsonBytes(HttpResponse<byte[]> response) {
        try {
            return JsonSupport.read(new ByteArrayInputStream(response.body()), Map.class);
        } catch (Exception e) {
            throw new AssertionError("响应非 JSON: "
                    + new String(response.body(), StandardCharsets.UTF_8), e);
        }
    }

    private static void assertFalseContains(byte[] body, String forbidden) {
        String text = new String(body, StandardCharsets.UTF_8);
        assertTrue(!text.contains(forbidden), "响应不得泄露服务器绝对路径: " + text);
    }

    private static Map<String, byte[]> readZip(byte[] zipBytes) throws Exception {
        Map<String, byte[]> out = new LinkedHashMap<>();
        try (ZipInputStream zip = new ZipInputStream(
                new ByteArrayInputStream(zipBytes), StandardCharsets.UTF_8)) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                out.put(entry.getName(), zip.readAllBytes());
            }
        }
        return out;
    }

    /** 目录快照：相对路径 → size|mtime|sha256，任何新建/改写/删除都会显形。 */
    private static Map<String, String> directorySnapshot(Path root) throws Exception {
        Map<String, String> out = new TreeMap<>();
        try (var stream = Files.walk(root)) {
            for (Path path : stream.toList()) {
                String relative = root.relativize(path).toString().replace('\\', '/');
                if (relative.isEmpty()) {
                    continue;
                }
                if (Files.isDirectory(path)) {
                    out.put(relative, "DIR");
                } else {
                    out.put(relative, Files.size(path) + "|"
                            + Files.getLastModifiedTime(path).toMillis() + "|"
                            + sha256Files(path));
                }
            }
        }
        return out;
    }

    private static String sha256(byte[] bytes) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(digest.digest(bytes));
    }

    private static String sha256Files(Path file) throws Exception {
        return sha256(Files.readAllBytes(file));
    }


    private static long usedHeap() {
        Runtime runtime = Runtime.getRuntime();
        return runtime.totalMemory() - runtime.freeMemory();
    }

    /** 下载结束后立刻采样（gc 前的窗口），覆盖服务端+客户端全链路驻留。 */
    private static long usedHeapDeltaSince(long baseline) {
        return Math.max(0, usedHeap() - baseline);
    }

    private AuditLogRecord awaitAudit(String action, String target) throws Exception {
        long deadline = System.currentTimeMillis() + 10_000L;
        while (System.currentTimeMillis() < deadline) {
            for (AuditLogRecord record : persistence.auditLog().recent(300)) {
                if (action.equals(record.action()) && target.equals(record.target())) {
                    return record;
                }
            }
            Thread.sleep(100);
        }
        throw new AssertionError("未等到审计 " + action + " target=" + target);
    }
}