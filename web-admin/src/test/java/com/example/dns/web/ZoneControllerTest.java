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

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.web.http.JsonSupport;
import com.example.dns.zone.ReloadableZoneManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ZoneControllerTest {

    private static final String EXAMPLE_ZONE = """
            $TTL 3600
            $ORIGIN example.com.
            www IN A 192.0.2.10
            """;

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private ReloadableZoneManager zoneManager;
    private HttpClient client;
    private String baseUrl;
    private String token;

    @BeforeEach
    void setUp() throws Exception {
        Path zones = tempDir.resolve("zones");
        Files.createDirectories(zones.resolve("default"));
        Files.writeString(zones.resolve("default").resolve("example.com.zone"),
                EXAMPLE_ZONE, StandardCharsets.UTF_8);

        zoneManager = new ReloadableZoneManager(zones);
        zoneManager.reload();

        DnsConfigManager configManager = DnsConfigManager.fromFiles();
        configManager.load();
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .zoneManager(zoneManager)
                .build();
        server.start();
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
        token = login();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
        }
        if (zoneManager != null) {
            zoneManager.close();
        }
    }

    @Test
    void status返回视图与zone列表() throws Exception {
        HttpResponse<String> response = get("/api/v1/zones/status");
        assertEquals(200, response.statusCode());

        Map<?, ?> body = json(response);
        List<?> views = (List<?>) body.get("views");
        assertEquals(1, views.size());
        Map<?, ?> defaultView = (Map<?, ?>) views.get(0);
        assertEquals("default", defaultView.get("id"));
        assertEquals("默认视图", defaultView.get("displayName"));
        assertTrue(views.stream().allMatch(item -> {
            Map<?, ?> view = (Map<?, ?>) item;
            return view.get("id") instanceof String
                    && view.get("displayName") instanceof String;
        }), "views 必须全部是 {id, displayName} 字符串对象: " + views);
        assertFalse((Boolean) body.get("watcherActive"), "测试未启动 watcher");

        List<?> zones = (List<?>) body.get("zones");
        assertEquals(1, zones.size());
        Map<?, ?> zone = (Map<?, ?>) zones.get(0);
        assertEquals("example.com", zone.get("name"));
        assertEquals("default", zone.get("view"));
        assertEquals(1, ((Number) zone.get("records")).intValue());
        assertTrue(((Number) zone.get("lastUpdated")).longValue() > 0);
    }

    @Test
    void 上传zone文件落盘并热重载() throws Exception {
        String content = """
                $TTL 60
                $ORIGIN new.example.
                @ IN A 203.0.113.9
                """;
        HttpResponse<String> response = upload("default", "new.example.zone", content);
        assertEquals(200, response.statusCode());

        Path written = zoneManager.zonesDirectory().resolve("default")
                .resolve("new.example.zone");
        assertTrue(Files.exists(written), "上传文件应落盘到目标视图目录");

        Map<?, ?> result = json(response);
        assertEquals(true, result.get("ok"));
        assertEquals("default", result.get("view"));
        assertEquals("new.example.zone", result.get("file"));

        Map<?, ?> status = (Map<?, ?>) result.get("status");
        List<?> zones = (List<?>) status.get("zones");
        assertTrue(zones.stream().anyMatch(item ->
                "new.example".equals(((Map<?, ?>) item).get("name"))));
    }

    @Test
    void 上传可创建新的网段视图目录() throws Exception {
        String content = """
                $TTL 60
                $ORIGIN example.com.
                www IN A 192.0.2.99
                """;
        HttpResponse<String> response = upload("v4_192.168.1.0_24", "example.com.zone", content);
        assertEquals(200, response.statusCode());

        Path written = zoneManager.zonesDirectory().resolve("v4_192.168.1.0_24")
                .resolve("example.com.zone");
        assertTrue(Files.exists(written));

        Map<?, ?> body = json(response);
        Map<?, ?> status = (Map<?, ?>) body.get("status");
        List<?> views = (List<?>) status.get("views");
        assertTrue(views.stream().anyMatch(item ->
                "v4_192.168.1.0_24".equals(((Map<?, ?>) item).get("id"))));
    }

    @Test
    void 非法文件名被拒绝() throws Exception {
        HttpResponse<String> response = upload("default", "../evil.zone", "$TTL 60\n");
        assertEquals(400, response.statusCode());
        assertEquals("INVALID_FILENAME", json(response).get("code"));
        assertFalse(Files.exists(zoneManager.zonesDirectory()
                .resolve("default").resolve("evil.zone")));
    }

    @Test
    void 非法视图目录被拒绝() throws Exception {
        HttpResponse<String> response = upload("../../etc", "evil.zone", "$TTL 60\n");
        assertEquals(400, response.statusCode());
        assertEquals("INVALID_VIEW", json(response).get("code"));
    }

    @Test
    void 非zone后缀被拒绝() throws Exception {
        HttpResponse<String> response = upload("default", "example.txt", "$TTL 60\n");
        assertEquals(400, response.statusCode());
        assertEquals("INVALID_FILENAME", json(response).get("code"));
    }

    @Test
    void 创建Zone并读取骨架记录() throws Exception {
        HttpResponse<String> created = send("POST", "/api/v1/zones",
                JsonSupport.write(Map.of("zoneName", "new.example",
                        "view", "default", "type", "FORWARD")));
        assertEquals(200, created.statusCode());

        Path file = zoneManager.zonesDirectory().resolve("default")
                .resolve("new.example.zone");
        assertTrue(Files.exists(file), "应创建 .zone 骨架文件");

        HttpResponse<String> response = get("/api/v1/zones/default/new.example/records");
        assertEquals(200, response.statusCode());
        List<?> records = (List<?>) json(response).get("records");
        assertEquals(2, records.size(), "空区应包含 SOA/NS 骨架");
        assertTrue(records.stream().anyMatch(r ->
                "SOA".equals(((Map<?, ?>) r).get("type"))));
        assertTrue(records.stream().anyMatch(r ->
                "NS".equals(((Map<?, ?>) r).get("type"))));
    }

    @Test
    void 添加记录保留原有记录并在reload后生效() throws Exception {
        send("POST", "/api/v1/zones", JsonSupport.write(Map.of(
                "zoneName", "api.example", "view", "default", "type", "FORWARD")));

        HttpResponse<String> added = send("POST",
                "/api/v1/zones/default/api.example/records",
                JsonSupport.write(Map.of("name", "www", "type", "A",
                        "ttl", 300, "value", "192.0.2.55")));
        assertEquals(200, added.statusCode());

        List<?> records = (List<?>) json(added).get("records");
        assertEquals(3, records.size(), "原 SOA/NS 必须保留，不能只写新记录");
        assertTrue(records.stream().anyMatch(r ->
                "SOA".equals(((Map<?, ?>) r).get("type"))));
        assertTrue(records.stream().anyMatch(r ->
                "NS".equals(((Map<?, ?>) r).get("type"))));
        assertTrue(records.stream().anyMatch(r -> {
            Map<?, ?> item = (Map<?, ?>) r;
            return "www".equals(item.get("name")) && "A".equals(item.get("type"))
                    && "192.0.2.55".equals(item.get("value"));
        }));

        // reload 后查询热路径立即命中新记录
        DnsRequest request = new DnsRequest("1", "10.0.0.1", "www.api.example.",
                RecordType.A, true, 0, new byte[0]);
        DnsResponse resolved = zoneManager.snapshot().resolve(request).orElseThrow();
        assertEquals("192.0.2.55", resolved.answers().get(0).value());
        assertTrue(resolved.authoritative());
    }

    @Test
    void 删除记录与删除Zone() throws Exception {
        send("POST", "/api/v1/zones", JsonSupport.write(Map.of(
                "zoneName", "del.example", "view", "default", "type", "FORWARD")));
        send("POST", "/api/v1/zones/default/del.example/records",
                JsonSupport.write(Map.of("name", "www", "type", "A",
                        "ttl", 300, "value", "192.0.2.1")));

        HttpResponse<String> deletedRecord = send("DELETE",
                "/api/v1/zones/default/del.example/records?name=www&type=A", null);
        assertEquals(200, deletedRecord.statusCode());
        assertEquals(2, ((List<?>) json(deletedRecord).get("records")).size(),
                "删除记录后应只剩 SOA/NS");

        HttpResponse<String> deletedZone = send("DELETE",
                "/api/v1/zones/default/del.example", null);
        assertEquals(200, deletedZone.statusCode());
        assertFalse(Files.exists(zoneManager.zonesDirectory()
                .resolve("default").resolve("del.example.zone")));
        assertEquals(404, get("/api/v1/zones/default/del.example/records").statusCode());
    }

    @Test
    void 新建网段视图并删除视图下所有Zone() throws Exception {
        HttpResponse<String> createdView = send("POST", "/api/v1/zones/views",
                JsonSupport.write(Map.of("cidr", "192.168.1.0/24",
                        "displayName", "办公室内网")));
        assertEquals(200, createdView.statusCode());
        Path viewDir = zoneManager.zonesDirectory().resolve("v4_192.168.1.0_24");
        assertTrue(Files.isDirectory(viewDir), "应创建 v4_192.168.1.0_24 目录");

        send("POST", "/api/v1/zones", JsonSupport.write(Map.of(
                "zoneName", "example.com", "view", "v4_192.168.1.0_24",
                "type", "FORWARD")));
        assertTrue(Files.exists(viewDir.resolve("example.com.zone")));

        // 后端 status 必须把网段视图的 Zone 放进 zones 数组，前端才能渲染下拉
        Map<?, ?> status = json(get("/api/v1/zones/status"));
        List<?> statusZones = (List<?>) status.get("zones");
        assertTrue(statusZones.stream().anyMatch(item -> {
            Map<?, ?> zone = (Map<?, ?>) item;
            return "example.com".equals(zone.get("name"))
                    && "v4_192.168.1.0_24".equals(zone.get("view"));
        }), "status.zones 必须包含网段视图的 Zone: " + status);
        List<?> statusViews = (List<?>) status.get("views");
        assertTrue(statusViews.stream().anyMatch(item -> {
            Map<?, ?> view = (Map<?, ?>) item;
            return "v4_192.168.1.0_24".equals(view.get("id"))
                    && "办公室内网".equals(view.get("displayName"));
        }), "status.views 必须包含自定义显示名: " + status);

        HttpResponse<String> deleted = send("DELETE",
                "/api/v1/zones/views/v4_192.168.1.0_24", null);
        assertEquals(200, deleted.statusCode());
        assertEquals(1, ((Number) json(deleted).get("deleted")).intValue());
        assertEquals(true, json(deleted).get("viewDeleted"));
        assertFalse(Files.exists(viewDir.resolve("example.com.zone")));
        assertFalse(Files.exists(viewDir), "空视图目录应被一并删除");
        Path viewsJson = zoneManager.zonesDirectory().resolve("views.json");
        if (Files.isRegularFile(viewsJson)) {
            assertFalse(Files.readString(viewsJson).contains("v4_192.168.1.0_24"),
                    "删除视图后应清理 views.json 映射");
        }
    }

    @Test
    void SOA与NS记录禁止删除() throws Exception {
        send("POST", "/api/v1/zones", JsonSupport.write(Map.of(
                "zoneName", "protect.example", "view", "default", "type", "FORWARD")));

        HttpResponse<String> soa = send("DELETE",
                "/api/v1/zones/default/protect.example/records?name=@&type=SOA", null);
        assertEquals(400, soa.statusCode());
        assertEquals("PROTECTED_RECORD", json(soa).get("code"));

        HttpResponse<String> ns = send("DELETE",
                "/api/v1/zones/default/protect.example/records?name=@&type=NS", null);
        assertEquals(400, ns.statusCode());
        assertEquals("PROTECTED_RECORD", json(ns).get("code"));
    }

    @Test
    void 新建空视图立即出现在status() throws Exception {
        // 回归用例：新建网段视图（仅目录、无 .zone）后，status.views 必须立即
        // 返回该视图（与 createView 的 Files.exists 查重同一份物理状态），
        // 否则 Tab3 列表不显示、新建 Zone 弹窗下拉选不到，且重复创建报 VIEW_EXISTS
        HttpResponse<String> created = send("POST", "/api/v1/zones/views",
                JsonSupport.write(Map.of("cidr", "192.168.9.0/24",
                        "displayName", "临时视图")));
        assertEquals(200, created.statusCode());

        Map<?, ?> status = json(get("/api/v1/zones/status"));
        List<?> views = (List<?>) status.get("views");
        assertTrue(views.stream().anyMatch(item -> {
            Map<?, ?> view = (Map<?, ?>) item;
            return "v4_192.168.9.0_24".equals(view.get("id"))
                    && "临时视图".equals(view.get("displayName"));
        }), "新建的空网段视图必须立即出现在 status.views: " + status);
        List<?> zones = (List<?>) status.get("zones");
        assertTrue(zones.stream().noneMatch(item ->
                "v4_192.168.9.0_24".equals(((Map<?, ?>) item).get("view"))),
                "空视图不应产生 zone 记录: " + status);
        assertTrue(Files.isDirectory(
                zoneManager.zonesDirectory().resolve("v4_192.168.9.0_24")),
                "空目录应保留，供后续新建 Zone");
    }

    @Test
    void 删除空视图清理目录与views映射() throws Exception {
        Path viewDir = zoneManager.zonesDirectory().resolve("v4_192.168.10.0_24");
        Files.createDirectories(viewDir);
        Files.writeString(zoneManager.zonesDirectory().resolve("views.json"),
                "{\"v4_192.168.10.0_24\":\"临时视图\"}", StandardCharsets.UTF_8);
        zoneManager.reload();

        HttpResponse<String> deleted = send("DELETE",
                "/api/v1/zones/views/v4_192.168.10.0_24", null);
        assertEquals(200, deleted.statusCode());
        assertEquals(true, json(deleted).get("viewDeleted"));
        assertFalse(Files.exists(viewDir));
        Path viewsJson = zoneManager.zonesDirectory().resolve("views.json");
        assertTrue(Files.isRegularFile(viewsJson));
        assertFalse(Files.readString(viewsJson).contains("v4_192.168.10.0_24"));
    }

    @Test
    void 空CIDR不能创建视图() throws Exception {
        HttpResponse<String> response = send("POST", "/api/v1/zones/views",
                JsonSupport.write(Map.of("cidr", "", "displayName", "x")));
        assertEquals(400, response.statusCode());
        assertEquals("INVALID_CIDR", json(response).get("code"));
        try (var stream = Files.list(zoneManager.zonesDirectory())) {
            assertFalse(stream.anyMatch(p -> p.getFileName().toString().startsWith("v4_")),
                    "空 CIDR 不应创建 v4_ 目录");
        }
    }

    @Test
    void 视图显示名可创建重命名且目录不变() throws Exception {
        HttpResponse<String> created = send("POST", "/api/v1/zones/views",
                JsonSupport.write(Map.of("cidr", "192.168.5.0/24",
                        "displayName", "办公室内网")));
        assertEquals(200, created.statusCode());
        Path viewDir = zoneManager.zonesDirectory().resolve("v4_192.168.5.0_24");
        assertTrue(Files.isDirectory(viewDir));

        // 空网段视图也已进入 status.views，无需先建 Zone 即可断言显示名

        Map<?, ?> status = json(get("/api/v1/zones/status"));
        List<?> views = (List<?>) status.get("views");
        assertTrue(views.stream().anyMatch(item -> {
            Map<?, ?> view = (Map<?, ?>) item;
            return "v4_192.168.5.0_24".equals(view.get("id"))
                    && "办公室内网".equals(view.get("displayName"));
        }), "status.views 应包含创建时的显示名: " + status);

        HttpResponse<String> renamed = send("PUT",
                "/api/v1/zones/views/v4_192.168.5.0_24/name",
                JsonSupport.write(Map.of("displayName", "研发内网")));
        assertEquals(200, renamed.statusCode());
        assertEquals("研发内网", json(renamed).get("displayName"));
        assertTrue(Files.isDirectory(viewDir), "物理目录不能被重命名/移动");

        Map<?, ?> after = json(get("/api/v1/zones/status"));
        List<?> afterViews = (List<?>) after.get("views");
        assertTrue(afterViews.stream().anyMatch(item -> {
            Map<?, ?> view = (Map<?, ?>) item;
            return "v4_192.168.5.0_24".equals(view.get("id"))
                    && "研发内网".equals(view.get("displayName"));
        }), "重命名后 status.views 应更新显示名: " + after);

        Path viewsJson = zoneManager.zonesDirectory().resolve("views.json");
        assertTrue(Files.isRegularFile(viewsJson));
        assertTrue(Files.readString(viewsJson).contains("研发内网"));
        try (var stream = Files.list(zoneManager.zonesDirectory())) {
            assertFalse(stream.anyMatch(p -> p.getFileName().toString().contains(".tmp-")),
                    "views.json 原子写后不应残留临时文件");
        }
    }

    @Test
    void default显示名可改且物理ID不变() throws Exception {
        HttpResponse<String> renamed = send("PUT",
                "/api/v1/zones/views/default/name",
                JsonSupport.write(Map.of("displayName", "总部默认")));
        assertEquals(200, renamed.statusCode());
        assertEquals("default", json(renamed).get("view"));
        assertEquals("总部默认", json(renamed).get("displayName"));

        Map<?, ?> status = json(get("/api/v1/zones/status"));
        List<?> views = (List<?>) status.get("views");
        assertTrue(views.stream().anyMatch(item -> {
            Map<?, ?> view = (Map<?, ?>) item;
            return "default".equals(view.get("id"))
                    && "总部默认".equals(view.get("displayName"));
        }), "default 的物理 ID 必须保持 default: " + status);

        HttpResponse<String> reset = send("PUT",
                "/api/v1/zones/views/default/name",
                JsonSupport.write(Map.of("displayName", "")));
        assertEquals(200, reset.statusCode());
        assertEquals("默认视图", json(reset).get("displayName"));
    }

    @Test
    void viewsJson损坏时优雅降级() throws Exception {
        Path viewsJson = zoneManager.zonesDirectory().resolve("views.json");
        Files.writeString(viewsJson, "{ broken json", StandardCharsets.UTF_8);

        HttpResponse<String> response = get("/api/v1/zones/status");
        assertEquals(200, response.statusCode());
        List<?> views = (List<?>) json(response).get("views");
        assertTrue(views.stream().anyMatch(item -> {
            Map<?, ?> view = (Map<?, ?>) item;
            return "default".equals(view.get("id"))
                    && "默认视图".equals(view.get("displayName"));
        }), "损坏的 views.json 应回退默认展示名: " + views);
    }

    @Test
    void 非法CIDR不能创建视图() throws Exception {
        HttpResponse<String> response = send("POST", "/api/v1/zones/views",
                JsonSupport.write(Map.of("cidr", "not-a-cidr", "displayName", "x")));
        assertEquals(400, response.statusCode());
        assertEquals("INVALID_CIDR", json(response).get("code"));
        try (var stream = Files.list(zoneManager.zonesDirectory())) {
            assertFalse(stream.anyMatch(p -> p.getFileName().toString().startsWith("v4_")),
                    "非法 CIDR 不应创建 v4_ 目录");
        }
    }

    @Test
    void TXT与MX记录可通过API添加() throws Exception {
        send("POST", "/api/v1/zones", JsonSupport.write(Map.of(
                "zoneName", "mail.example", "view", "default", "type", "FORWARD")));

        HttpResponse<String> txt = send("POST",
                "/api/v1/zones/default/mail.example/records",
                JsonSupport.write(Map.of("name", "@", "type", "TXT", "ttl", 300,
                        "value", "v=spf1 include:_spf.google.com ~all")));
        assertEquals(200, txt.statusCode());

        HttpResponse<String> mx = send("POST",
                "/api/v1/zones/default/mail.example/records",
                JsonSupport.write(Map.of("name", "@", "type", "MX", "ttl", 300,
                        "value", "10 mail.example.com")));
        assertEquals(200, mx.statusCode());

        List<?> records = (List<?>) json(mx).get("records");
        assertTrue(records.stream().anyMatch(r -> {
            Map<?, ?> item = (Map<?, ?>) r;
            return "TXT".equals(item.get("type"))
                    && String.valueOf(item.get("value")).contains("v=spf1");
        }));
        assertTrue(records.stream().anyMatch(r -> {
            Map<?, ?> item = (Map<?, ?>) r;
            return "MX".equals(item.get("type"))
                    && "10 mail.example.com.".equals(item.get("value"));
        }));
    }

    @Test
    void MX格式非法返回400() throws Exception {
        send("POST", "/api/v1/zones", JsonSupport.write(Map.of(
                "zoneName", "badmx.example", "view", "default", "type", "FORWARD")));

        HttpResponse<String> response = send("POST",
                "/api/v1/zones/default/badmx.example/records",
                JsonSupport.write(Map.of("name", "@", "type", "MX", "ttl", 300,
                        "value", "mail.example.com")));

        assertEquals(400, response.statusCode());
        assertEquals("INVALID_RECORD", json(response).get("code"));
    }

    @Test
    void 多值A按value精确删除() throws Exception {
        send("POST", "/api/v1/zones", JsonSupport.write(Map.of(
                "zoneName", "multi.example", "view", "default", "type", "FORWARD")));
        for (String ip : List.of("192.0.2.10", "192.0.2.11", "192.0.2.12")) {
            HttpResponse<String> added = send("POST",
                    "/api/v1/zones/default/multi.example/records",
                    JsonSupport.write(Map.of("name", "www", "type", "A",
                            "ttl", 300, "value", ip)));
            assertEquals(200, added.statusCode());
        }

        HttpResponse<String> deleted = send("DELETE",
                "/api/v1/zones/default/multi.example/records"
                        + "?name=www&type=A&value=192.0.2.11", null);
        assertEquals(200, deleted.statusCode());

        List<?> records = (List<?>) json(deleted).get("records");
        assertTrue(records.stream().anyMatch(r -> "A".equals(((Map<?, ?>) r).get("type"))
                && "192.0.2.10".equals(((Map<?, ?>) r).get("value"))));
        assertTrue(records.stream().anyMatch(r -> "A".equals(((Map<?, ?>) r).get("type"))
                && "192.0.2.12".equals(((Map<?, ?>) r).get("value"))));
        assertFalse(records.stream().anyMatch(r -> "A".equals(((Map<?, ?>) r).get("type"))
                && "192.0.2.11".equals(((Map<?, ?>) r).get("value"))));
    }

    private String login() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", "admin", "password", "admin")),
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode());
        Map<?, ?> body = json(response);
        Object issued = body.get("token");
        assertNotNull(issued);
        return issued.toString();
    }

    private HttpResponse<String> get(String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String path, String json)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token);
        if (json == null) {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            builder.header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofString(
                            json, StandardCharsets.UTF_8));
        }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> upload(String view, String fileName, String content)
            throws Exception {
        String boundary = "----zoneTestBoundary";
        String body = "--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"file\"; filename=\""
                + fileName + "\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n"
                + content + "\r\n--" + boundary + "--\r\n";
        String encodedView = URLEncoder.encode(view, StandardCharsets.UTF_8);
        HttpRequest request = HttpRequest.newBuilder(
                        URI.create(baseUrl + "/api/v1/zones/upload?view=" + encodedView))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofByteArray(
                        body.getBytes(StandardCharsets.UTF_8)))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static Map<?, ?> json(HttpResponse<String> response) throws Exception {
        return JsonSupport.read(new ByteArrayInputStream(
                response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
    }
}