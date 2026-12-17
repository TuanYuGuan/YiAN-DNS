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

import com.example.dns.api.RecordType;
import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.http.JsonSupport;
import com.example.dns.zone.ReloadableZoneManager;
import com.example.dns.zone.ZoneData;
import com.example.dns.zone.ZoneRecord;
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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * DDNS 接口端到端测试：Basic 鉴权、IP 校验、防篡改（只改已存在记录）、原子写 + reload。
 * 实跑 JDK HttpServer（与 ZoneControllerTest 同一套基建），admin/admin 默认凭据。
 */
class DdnsControllerTest {

    private static final String EXAMPLE_ZONE = """
            $TTL 300
            $ORIGIN example.com.
            home IN A 192.0.2.10
            host IN AAAA 2001:db8::10
            txt IN TXT "hello"
            """;

    private static final String BASIC_ADMIN = "Basic " + Base64.getEncoder()
            .encodeToString("admin:admin".getBytes(StandardCharsets.UTF_8));

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private ReloadableZoneManager zoneManager;
    /** 真实 SQLite：Bearer 用例的多用户体系（sys_users/sys_tokens/sys_user_permissions）。 */
    private SqlitePersistenceService persistence;
    /** 配置管理器（B7 负例运行时热切换合规开关用）。 */
    private DnsConfigManager configManager;
    /** 管理员登录会话缓存（发 Token/吊销接口用，惰性登录）。 */
    private String adminSessionToken;
    private HttpClient client;
    private String baseUrl;
    private Path zoneFile;

    @BeforeEach
    void setUp() throws Exception {
        Path zones = tempDir.resolve("zones");
        zoneFile = zones.resolve("default").resolve("example.com.zone");
        Files.createDirectories(zoneFile.getParent());
        Files.writeString(zoneFile, EXAMPLE_ZONE, StandardCharsets.UTF_8);

        zoneManager = new ReloadableZoneManager(zones);
        zoneManager.reload();

        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .open();
        configManager = DnsConfigManager.fromFiles();
        configManager.load();
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .zoneManager(zoneManager)
                .build();
        server.start();
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
        }
        if (zoneManager != null) {
            zoneManager.close();
        }
        if (persistence != null) {
            persistence.close();
        }
    }

    @Test
    void 缺少凭据或密码错误返回401并携带WWWAuthenticate() throws Exception {
        HttpResponse<String> noAuth = ddns("?domain=home.example.com&ip=203.0.113.1", null, Map.of());
        assertEquals(401, noAuth.statusCode());
        List<String> challenge = noAuth.headers().allValues("WWW-Authenticate");
        assertEquals(1, challenge.size());
        assertEquals("Basic realm=\"YiANDNS\"", challenge.get(0));

        String wrongPassword = "Basic " + Base64.getEncoder()
                .encodeToString("admin:wrong-password".getBytes(StandardCharsets.UTF_8));
        HttpResponse<String> badPassword = ddns("?domain=home.example.com&ip=203.0.113.1",
                wrongPassword, Map.of());
        assertEquals(401, badPassword.statusCode());
        // 鉴权失败绝不写盘
        assertFalse(Files.readString(zoneFile).contains("203.0.113.1"));
    }

    @Test
    void 非法ip参数返回400() throws Exception {
        for (String badIp : new String[] {"999.1.2.3", "not-an-ip", "example.com", "1.2.3.4.5"}) {
            HttpResponse<String> response = ddns(
                    "?domain=home.example.com&ip=" + java.net.URLEncoder.encode(badIp,
                            StandardCharsets.UTF_8), BASIC_ADMIN, Map.of());
            assertEquals(400, response.statusCode(), "ip=" + badIp);
            assertEquals("INVALID_IP", ((Map<?, ?>) json(response)).get("code"));
        }
        assertFalse(Files.readString(zoneFile).contains("999.1.2.3"));
    }

    @Test
    void 不属于任何zone的域名返回404() throws Exception {
        // nosuch.example.org 不在任何 Zone 的 origin 之下：域名定位失败
        HttpResponse<String> response = ddns(
                "?domain=nosuch.example.org&ip=203.0.113.5", BASIC_ADMIN, Map.of());
        assertEquals(404, response.statusCode());
        Map<?, ?> body = json(response);
        assertEquals("DOMAIN_NOT_FOUND", body.get("code"));
        assertFalse(Files.readString(zoneFile).contains("nosuch"));
    }

    @Test
    void zone内无记录的子域名返回403() throws Exception {
        // nosuch.example.com 位于 example.com zone 内但没有 A 记录：
        // 防篡改语义下不允许新建，返回 403 而非 404
        HttpResponse<String> response = ddns(
                "?domain=nosuch.example.com&ip=203.0.113.5", BASIC_ADMIN, Map.of());
        assertEquals(403, response.statusCode());
        assertEquals("RECORD_NOT_PERMITTED", ((Map<?, ?>) json(response)).get("code"));
        assertFalse(Files.readString(zoneFile).contains("203.0.113.5"));
    }

    @Test
    void 域名存在但无地址记录返回403() throws Exception {
        // txt.example.com 只有 TXT 记录：只允许更新已存在的 A/AAAA，绝不新建
        HttpResponse<String> response = ddns(
                "?domain=txt.example.com&ip=203.0.113.5", BASIC_ADMIN, Map.of());
        assertEquals(403, response.statusCode());
        assertEquals("RECORD_NOT_PERMITTED", ((Map<?, ?>) json(response)).get("code"));
        assertFalse(Files.readString(zoneFile).contains("203.0.113.5"));
    }

    @Test
    void 地址版本不匹配返回400() throws Exception {
        // home 只有 A 记录，传入 IPv6 必须拒绝
        HttpResponse<String> response = ddns(
                "?domain=home.example.com&ip=2001:db8::99", BASIC_ADMIN, Map.of());
        assertEquals(400, response.statusCode());
        assertEquals("INVALID_RECORD_UPDATE", ((Map<?, ?>) json(response)).get("code"));
        assertFalse(Files.readString(zoneFile).contains("2001:db8::99"));
    }

    @Test
    void 成功更新A记录并触发reload() throws Exception {
        HttpResponse<String> response = ddns(
                "?domain=home.example.com&ip=203.0.113.5", BASIC_ADMIN, Map.of());
        assertEquals(200, response.statusCode());
        Map<?, ?> body = json(response);
        assertEquals("success", body.get("status"));
        assertEquals("home.example.com", body.get("domain"));
        assertEquals("203.0.113.5", body.get("ip"));
        assertEquals("default", body.get("view"));
        assertEquals("example.com", body.get("zone"));

        // 原子写落盘：新 IP 在、旧 IP 不在
        String content = Files.readString(zoneFile);
        assertTrue(content.contains("203.0.113.5"));
        assertFalse(content.contains("192.0.2.10"));

        // reload 后内存快照已更新（热更新实证）
        ZoneRecord record = lookup(owner("home.example.com"), RecordType.A);
        assertEquals("203.0.113.5", record.value());
    }

    @Test
    void 成功更新AAAA记录() throws Exception {
        HttpResponse<String> response = ddns(
                "?domain=host.example.com&ip=2001:db8::20", BASIC_ADMIN, Map.of());
        assertEquals(200, response.statusCode());
        Map<?, ?> body = json(response);
        assertEquals("success", body.get("status"));
        assertEquals("host.example.com", body.get("domain"));

        String content = Files.readString(zoneFile);
        assertTrue(content.toUpperCase().contains("AAAA"), "AAAA 记录类型保留");
        assertTrue(content.contains("2001:db8"), "新 IPv6 地址已写入");
        assertFalse(content.contains("2001:db8::10"), "旧 IPv6 地址已替换");
    }

    @Test
    void 缺省ip时使用远端地址更新成功() throws Exception {
        // HttpClient 直连 127.0.0.1，未传 ip 时应取 TCP 远端地址
        HttpResponse<String> response = ddns("?domain=home.example.com", BASIC_ADMIN, Map.of());
        assertEquals(200, response.statusCode());
        Map<?, ?> body = json(response);
        assertEquals("success", body.get("status"));
        assertEquals("127.0.0.1", body.get("ip"));
        assertEquals("127.0.0.1", lookup(owner("home.example.com"), RecordType.A).value());
    }

    @Test
    void XForwardedFor优先于远端地址() throws Exception {
        HttpResponse<String> response = ddns("?domain=home.example.com", BASIC_ADMIN,
                Map.of("X-Forwarded-For", "198.51.100.9, 10.0.0.1"));
        assertEquals(200, response.statusCode());
        assertEquals("198.51.100.9", ((Map<?, ?>) json(response)).get("ip"));
        assertEquals("198.51.100.9", lookup(owner("home.example.com"), RecordType.A).value());
    }

    @Test
    void 非法视图返回400() throws Exception {
        HttpResponse<String> response = ddns(
                "?domain=home.example.com&ip=203.0.113.5&view=../hack", BASIC_ADMIN, Map.of());
        assertEquals(400, response.statusCode());
        assertEquals("INVALID_VIEW", ((Map<?, ?>) json(response)).get("code"));
    }

    @Test
    void 显式view等于default时正常上报() throws Exception {
        // 回归：normalizeView 曾丢失显式 default 放行分支，显式传 view=default 被误判
        // 非法（Ruby 客户端默认配置即显式传 default，Linux 实跑 4 域名全量 400）。
        // 大小写不敏感口径一并覆盖（normalizeView 内部 toLowerCase）。
        HttpResponse<String> lower = ddns(
                "?domain=home.example.com&ip=203.0.113.8&view=default", BASIC_ADMIN, Map.of());
        assertEquals(200, lower.statusCode());
        assertEquals("default", ((Map<?, ?>) json(lower)).get("view"));

        HttpResponse<String> upper = ddns(
                "?domain=home.example.com&ip=203.0.113.9&view=DEFAULT", BASIC_ADMIN, Map.of());
        assertEquals(200, upper.statusCode());
        assertEquals("default", ((Map<?, ?>) json(upper)).get("view"));
    }

    @Test
    void 显式v4视图但目录不存在时返回404() throws Exception {
        // 合法 v4_ 编码但该视图目录未建 Zone：view 校验放行，在域名定位阶段 404
        HttpResponse<String> response = ddns(
                "?domain=home.example.com&ip=203.0.113.8&view=v4_192.168.1.0_24",
                BASIC_ADMIN, Map.of());
        assertEquals(404, response.statusCode());
        assertEquals("DOMAIN_NOT_FOUND", ((Map<?, ?>) json(response)).get("code"));
    }

    // ===================== API Token（Bearer）鉴权用例 =====================

    @Test
    void 有效BearerToken更新成功并写盘() throws Exception {
        long adminId = userIdOf("admin");
        Map<?, ?> issued = json(issueApiToken(adminId, "ddns-ci"));
        String apiToken = String.valueOf(issued.get("token"));
        assertTrue(apiToken.length() >= 40, "签发 Token 应为高熵长串");

        HttpResponse<String> response = ddns(
                "?domain=home.example.com&ip=203.0.113.60&view=default",
                "Bearer " + apiToken, Map.of());
        assertEquals(200, response.statusCode(), "有效 Token + ZONE WRITE 应成功: " + response.body());
        assertEquals("success", ((Map<?, ?>) json(response)).get("status"));
        assertTrue(Files.readString(zoneFile).contains("203.0.113.60"));
        assertFalse(response.body().contains(apiToken), "响应绝不回显 Token");
    }

    @Test
    void 无效BearerToken返回401不回显凭据() throws Exception {
        String bogus = "yian0000000000000000000000000000000000NOTAKEY";
        HttpResponse<String> response = ddns(
                "?domain=home.example.com&ip=203.0.113.61", "Bearer " + bogus, Map.of());
        assertEquals(401, response.statusCode());
        assertEquals("UNAUTHORIZED", ((Map<?, ?>) json(response)).get("code"));
        assertFalse(response.body().contains(bogus), "401 响应绝不回显 Token 原文");
        assertFalse(Files.readString(zoneFile).contains("203.0.113.61"), "鉴权失败绝不写盘");
        // 存量 Basic 客户端重试兼容：401 仍携带 Basic 挑战头
        assertEquals(List.of("Basic realm=\"YiANDNS\""),
                response.headers().allValues("WWW-Authenticate"));
    }

    @Test
    void 已吊销Token返回401且与无效Token同文案无状态oracle() throws Exception {
        long adminId = userIdOf("admin");
        Map<?, ?> issued = json(issueApiToken(adminId, "to-revoke"));
        String apiToken = String.valueOf(issued.get("token"));
        long tokenId = ((Number) issued.get("id")).longValue();

        assertEquals(200, ddns("?domain=home.example.com&ip=203.0.113.62",
                "Bearer " + apiToken, Map.of()).statusCode(), "吊销前应可用");
        HttpResponse<String> revoke = call("DELETE",
                "/api/v1/admin/users/" + adminId + "/tokens/" + tokenId, null, adminSession());
        assertEquals(200, revoke.statusCode());
        assertEquals(Boolean.TRUE, json(revoke).get("revoked"));

        HttpResponse<String> afterRevoke = ddns("?domain=home.example.com&ip=203.0.113.63",
                "Bearer " + apiToken, Map.of());
        HttpResponse<String> bogus = ddns("?domain=home.example.com&ip=203.0.113.63",
                "Bearer totally-bogus-token-value", Map.of());
        assertEquals(401, afterRevoke.statusCode(), "吊销后必须 401");
        // 统一 401：吊销与无效原因的文案完全一致，绝不泄露「曾有效但被吊销」状态
        assertEquals(json(bogus).get("message"), json(afterRevoke).get("message"));
        assertFalse(Files.readString(zoneFile).contains("203.0.113.63"));
    }

    @Test
    void VIEWER用户的Token被403拒绝且不改写Zone() throws Exception {
        long viewerId = createUser("ddns-viewer", "viewer-pass-123", "VIEWER");
        String viewerToken = String.valueOf(json(issueApiToken(viewerId, "viewer-ci")).get("token"));

        HttpResponse<String> response = ddns(
                "?domain=home.example.com&ip=203.0.113.64", "Bearer " + viewerToken, Map.of());
        assertEquals(403, response.statusCode(), "VIEWER 的 ZONE 默认只读，DDNS 写必须 403");
        Map<?, ?> body = json(response);
        assertEquals("PERMISSION_DENIED", body.get("code"));
        assertFalse(String.valueOf(body.get("message")).contains(viewerToken), "403 绝不回显 Token");
        assertFalse(Files.readString(zoneFile).contains("203.0.113.64"), "越权拒绝不得触碰 Zone");
    }

    // ===================== B7 负例：合规禁用 DDNS Basic 过渡通道 =====================

    /**
     * 以生产形态启动独立合规管理面（启动即合规 + 反代监听，listenerSecure=true，
     * 不触发 B2 闸门B 的 fail-closed）——共享同一 ZoneManager 与 SQLite，
     * 仅 configManager/端口独立。
     */
    private WebAdminServer startCompliantServer() throws Exception {
        DnsConfigManager compliantConfig = DnsConfigManager.fromFiles();
        compliantConfig.load();
        compliantConfig.updateOverlay(Map.of(
                "compliance", Map.of("level2Enabled", true),
                "web", Map.of("tls", Map.of("terminatedByProxy", true))));
        assertTrue(compliantConfig.current().compliance().level2Enabled());
        WebAdminServer compliantServer = WebAdminServer.builder(
                        new InetSocketAddress("127.0.0.1", 0))
                .configManager(compliantConfig)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules-compliant.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .zoneManager(zoneManager)
                .build();
        compliantServer.start();
        return compliantServer;
    }

    private HttpResponse<String> ddnsTo(String base, String query, String auth,
                                        Map<String, String> headers) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(
                URI.create(base + "/api/v1/ddns/update" + query)).GET();
        if (auth != null) {
            builder.header("Authorization", auth);
        }
        headers.forEach(builder::header);
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    // B7 负例 1：合规开启 + 正确 Basic 口令 → 401（口令根本不进校验），Zone 不变 + 审计留痕
    @Test
    void 合规开启时正确Basic口令仍被拒绝且Zone不变() throws Exception {
        WebAdminServer compliantServer = startCompliantServer();
        try {
            String base = "http://127.0.0.1:" + compliantServer.port();
            HttpResponse<String> response = ddnsTo(base,
                    "?domain=home.example.com&ip=203.0.113.70", BASIC_ADMIN,
                    Map.of("X-Forwarded-Proto", "https"));

            assertEquals(401, response.statusCode(),
                    "合规开启时 Basic 通道必须整体禁用（即使口令正确）: " + response.body());
            Map<?, ?> body = json(response);
            assertEquals("UNAUTHORIZED", body.get("code"));
            assertTrue(String.valueOf(body.get("message")).contains("Basic"),
                    "提示必须指向 Basic 通道已禁用: " + body.get("message"));
            assertFalse(Files.readString(zoneFile).contains("203.0.113.70"),
                    "被拒请求绝不允许改写 Zone（弱口令爆破面封死）");

            // 审计留痕：DDNS_BASIC_DISABLED 必须写入（异步落库 → flushNow 后可见）
            persistence.auditLog().flushNow();
            assertTrue(persistence.auditLog().recent(50).stream()
                            .anyMatch(r -> "DDNS_BASIC_DISABLED".equals(r.action())),
                    "禁用事件必须写入审计");
        } finally {
            compliantServer.stop();
        }
    }

    // B7 正向：合规开启时 Bearer API Token 机器面保留，更新成功
    @Test
    void 合规开启时Bearer机器面保留可用() throws Exception {
        // Token 签发走本 server（合规关，无 XFP 要求）；API Token 持久于共享 SQLite，
        // 合规管理面的 UserService 从同一 userStore 校验 → 跨实例有效
        long adminId = userIdOf("admin");
        Map<?, ?> issued = json(issueApiToken(adminId, "ddns-compliant"));
        String apiToken = String.valueOf(issued.get("token"));

        WebAdminServer compliantServer = startCompliantServer();
        try {
            String base = "http://127.0.0.1:" + compliantServer.port();
            HttpResponse<String> response = ddnsTo(base,
                    "?domain=home.example.com&ip=203.0.113.71&view=default",
                    "Bearer " + apiToken,
                    Map.of("X-Forwarded-Proto", "https"));

            assertEquals(200, response.statusCode(),
                    "合规开启时 Bearer 机器面必须保留: " + response.body());
            assertEquals("success", json(response).get("status"));
            assertTrue(Files.readString(zoneFile).contains("203.0.113.71"));
        } finally {
            compliantServer.stop();
        }
    }

    // B7 回归：合规关闭时 Basic 历史行为不变（成功更新 + 401 挑战头口径见既有用例）
    @Test
    void 合规关闭时Basic历史行为回归() throws Exception {
        assertFalse(configManager.current().compliance().level2Enabled(),
                "前置：合规关闭");

        HttpResponse<String> response = ddns(
                "?domain=home.example.com&ip=203.0.113.72", BASIC_ADMIN, Map.of());

        assertEquals(200, response.statusCode(),
                "合规关闭时 Basic 必须保持历史行为: " + response.body());
        assertEquals("success", json(response).get("status"));
        assertTrue(Files.readString(zoneFile).contains("203.0.113.72"));
    }

    // ===================== Bearer 用例辅助（真实多用户体系 REST） =====================

    /** 默认管理员会话 Token（签发/吊销入口要求 SUPER_ADMIN 会话）。 */
    private String adminSession() throws Exception {
        if (adminSessionToken == null) {
            HttpResponse<String> login = call("POST", "/api/auth/login",
                    JsonSupport.write(Map.of("username", "admin", "password", "admin")), null);
            assertEquals(200, login.statusCode(), "默认管理员应可登录: " + login.body());
            adminSessionToken = String.valueOf(json(login).get("token"));
        }
        return adminSessionToken;
    }

    @SuppressWarnings("unchecked")
    private long userIdOf(String username) throws Exception {
        HttpResponse<String> users = call("GET", "/api/v1/admin/users", null, adminSession());
        assertEquals(200, users.statusCode());
        for (Map<?, ?> user : (List<Map<?, ?>>) json(users).get("users")) {
            if (username.equals(user.get("username"))) {
                return ((Number) user.get("id")).longValue();
            }
        }
        throw new AssertionError("未找到用户: " + username);
    }

    private long createUser(String username, String password, String role) throws Exception {
        HttpResponse<String> created = call("POST", "/api/v1/admin/users",
                JsonSupport.write(Map.of("username", username, "password", password, "role", role)),
                adminSession());
        assertEquals(201, created.statusCode(), "创建用户应成功: " + created.body());
        return ((Number) json(created).get("id")).longValue();
    }

    /** 签发 API Token：响应 {id, token}，明文仅此一次。 */
    private HttpResponse<String> issueApiToken(long userId, String name) throws Exception {
        HttpResponse<String> created = call("POST", "/api/v1/admin/users/" + userId + "/tokens",
                JsonSupport.write(Map.of("tokenName", name)), adminSession());
        assertEquals(201, created.statusCode(), "签发 Token 应成功: " + created.body());
        return created;
    }

    private HttpResponse<String> call(String method, String path, String jsonBody, String bearer)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .method(method, HttpRequest.BodyPublishers.ofString(
                        jsonBody == null ? "" : jsonBody, StandardCharsets.UTF_8));
        if (bearer != null) {
            builder.header("Authorization", "Bearer " + bearer);
        }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private ZoneRecord lookup(String owner, RecordType type) {
        ZoneData zone = zoneManager.snapshot().defaultView().zoneFor(owner);
        assertNotNull(zone, "reload 后快照应包含该域名: " + owner);
        ZoneData.Lookup result = zone.lookup(owner, type);
        assertInstanceOf(ZoneData.Found.class, result,
                "reload 后应查到 " + owner + " " + type);
        return ((ZoneData.Found) result).records().get(0);
    }

    private static String owner(String domain) {
        return domain;
    }

    private HttpResponse<String> ddns(String query, String basic, Map<String, String> headers)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(
                URI.create(baseUrl + "/api/v1/ddns/update" + query)).GET();
        if (basic != null) {
            builder.header("Authorization", basic);
        }
        headers.forEach(builder::header);
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static Map<?, ?> json(HttpResponse<String> response) throws Exception {
        return JsonSupport.read(new ByteArrayInputStream(
                response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
    }
}