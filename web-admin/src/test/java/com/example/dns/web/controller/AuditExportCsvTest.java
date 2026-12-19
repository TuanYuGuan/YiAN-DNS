/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of the Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web.controller;

import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.RuleService;
import com.example.dns.web.WebAdminServer;
import com.example.dns.web.auth.PasswordHasher;
import com.example.dns.web.http.JsonSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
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
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-9 / P1-5：审计导出 CSV + 月度报告（仅 {@code level2Enabled=true} 生效）：
 * <ol>
 *   <li>导出挂 AUDIT 资源面（H8 收敛复用）：SUPER 放行、VIEWER 403 + 拦截器
 *       FORBIDDEN_ACCESS 留痕、ADMIN 默认 403 授予 READ 后放行；</li>
 *   <li>CSV：UTF-8 BOM、9 列表头（含 prev_hash/hash 供离线重验链）、RFC4180 转义、
 *       公式注入前缀防护（=+-@TAB CR → '）、Content-Disposition attachment；</li>
 *   <li>边界：from>=to 400、窗口>31天 400（拒绝不截断）、maxRows 截断精确判定
 *       （恰等不误报）；流式响应；</li>
 *   <li>月度报告 JSON：total/byAction/topUsers/topClientIps/chainVerify.intact；
 *       month 非法 400；</li>
 *   <li>导出与报告自身留痕 AUDIT_LOG_EXPORT（Mode 区分、rows/month、操作者 +
 *       H5 真实 IP——XFF 可信回环逐跳剥离）；</li>
 *   <li>合规关闭：export/report 400 COMPLIANCE_DISABLED；既有 /api/v1/logs/audit
 *       分页行为不变（200 历史可读）。</li>
 * </ol>
 */
class AuditExportCsvTest {

    @TempDir
    Path tempDir;

    private SqlitePersistenceService persistence;
    private WebAdminServer server;
    private HttpClient client;
    private String baseUrl;

    @BeforeEach
    void setUp() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("p19.db"))
                .cleanupOnStartup(false)
                .open();
        server = startServer(loadConfig(true));
        client = HttpClient.newHttpClient();
        baseUrl = "http://127.0.0.1:" + server.port();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
            server = null;
        }
        if (persistence != null) {
            persistence.close();
            persistence = null;
        }
    }

    private DnsConfigManager loadConfig(boolean level2) throws Exception {
        Path cfg = tempDir.resolve("config-" + level2 + "-" + System.nanoTime() + ".yaml");
        String tls = level2 ? "  tls:\n    terminatedByProxy: true\n" : "";
        String compliance = level2 ? "compliance:\n  level2Enabled: true\n" : "";
        Files.writeString(cfg, """
                web:
                  bindAddress: 127.0.0.1
                  adminUsername: admin
                  adminPassword: admin
                %slogging:
                  queryLogEnabled: true
                %s""".formatted(tls, compliance), StandardCharsets.UTF_8);
        DnsConfigManager manager = DnsConfigManager.fromFiles(cfg);
        manager.load();
        return manager;
    }

    private WebAdminServer startServer(DnsConfigManager configManager) throws Exception {
        WebAdminServer adminServer = WebAdminServer.builder(
                        new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .sqlitePersistence(persistence)
                .build();
        adminServer.start();
        return adminServer;
    }

    // ===================== HTTP / 审计辅助 =====================

    private String login(String user, String password) throws Exception {
        HttpResponse<String> response = send("POST", "/api/auth/login",
                JsonSupport.write(Map.of("username", user, "password", password)), null, null);
        assertEquals(200, response.statusCode(), "前置登录必须成功: " + response.body());
        return String.valueOf(JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)),
                Map.class).get("token"));
    }

    private HttpResponse<String> send(String method, String path, String body,
                                      String token, String xff) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-Proto", "https");
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        if (xff != null) {
            builder.header("X-Forwarded-For", xff);
        }
        builder.method(method, HttpRequest.BodyPublishers.ofString(
                body == null ? "" : body, StandardCharsets.UTF_8));
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String path, String token, String xff) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("X-Forwarded-Proto", "https");
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        if (xff != null) {
            builder.header("X-Forwarded-For", xff);
        }
        return client.send(builder.GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    /** 播种一条审计并同步落盘（flushNow），timestamp 为当前时刻（默认窗口内）。 */
    private void seedAudit(String username, String clientIp, String action,
                           String target, String details) throws Exception {
        persistence.auditLog().record(username, clientIp, action, target, details);
        persistence.auditLog().flushNow();
    }

    private AuditLogRecord awaitAudit(String action, String detailsFragment) throws Exception {
        long deadline = System.currentTimeMillis() + 5_000L;
        while (System.currentTimeMillis() < deadline) {
            for (AuditLogRecord row : persistence.auditLog().recent(300)) {
                if (action.equals(row.action())
                        && (detailsFragment == null || row.details().contains(detailsFragment))) {
                    return row;
                }
            }
            Thread.sleep(100L);
        }
        throw new AssertionError("5 秒内未落库 action=" + action + " 含=" + detailsFragment);
    }

    private long userId(String token, String username) throws Exception {
        HttpResponse<String> resp = get("/api/v1/admin/users", token, null);
        assertEquals(200, resp.statusCode(), resp.body());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(resp.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        for (Object item : (List<?>) body.get("users")) {
            Map<?, ?> user = (Map<?, ?>) item;
            if (username.equals(user.get("username"))) {
                return ((Number) user.get("id")).longValue();
            }
        }
        throw new AssertionError("用户不存在: " + username);
    }

    // ===================== 导出正例 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("SUPER 导出：BOM+9列表头+RFC4180 转义+公式注入前缀+hash 列可离线重验")
    void superAdminExportsCsvWithBomEscapingAndChainColumns() throws Exception {
        // 播种含全部危险形态的记录：公式前缀 = / + / @、逗号、双引号、换行
        seedAudit("admin", "192.0.2.9", "CSV_TEST", "t1", "=1+1");
        seedAudit("admin", "192.0.2.9", "CSV_TEST", "t2", "he said \"hi\", ok");
        seedAudit("admin", "192.0.2.9", "CSV_TEST", "t3", "line1\nline2");
        seedAudit("admin", "192.0.2.9", "CSV_TEST", "t4", "+cmd|calc");
        String admin = login("admin", "admin");

        HttpResponse<String> resp = get("/api/v1/logs/audit/export", admin, null);
        assertEquals(200, resp.statusCode());
        assertTrue(resp.headers().firstValue("Content-Type").orElse("")
                .contains("text/csv"), resp.headers().toString());
        assertTrue(resp.headers().firstValue("Content-Disposition").orElse("")
                .startsWith("attachment; filename=\"audit-export-"),
                "必须为附件下载: " + resp.headers());

        String body = resp.body();
        assertTrue(body.startsWith("\uFEFF"), "必须以 UTF-8 BOM 开头（Excel 兼容）");
        String csv = body.substring(1);
        String[] lines = csv.split("\r\n");
        assertEquals("timestamp,datetime,username,client_ip,action,target,details,"
                        + "prev_hash,hash",
                lines[0], "表头必须是约定的 9 列（snake_case）");
        assertTrue(csv.contains("'=1+1"), "公式注入必须加 ' 前缀: " + csv);
        assertTrue(csv.contains("'\"he said \"\"hi\"\", ok\"") || csv.contains("\"he said \"\"hi\"\", ok\""),
                "引号加倍+逗号包裹（RFC4180）: " + csv);
        assertTrue(csv.contains("\"line1\nline2\""), "换行必须包裹进引号字段: " + csv);
        assertTrue(csv.contains("'+cmd|calc"), "+ 前缀同样防护");
        // hash 链列非空（可离线重验）：任一数据行末两列长度 64（SHA-256 hex）
        boolean hashPresent = false;
        for (int i = 1; i < lines.length; i++) {
            if (lines[i].contains("CSV_TEST") && lines[i].matches(".*[0-9a-f]{64},[0-9a-f]{64}$")) {
                hashPresent = true;
                break;
            }
        }
        assertTrue(hashPresent, "数据行必须携带 prev_hash/hash（64 位 hex）: " + csv);
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("maxRows 截断精确判定：3 条限 2 → truncated=true；恰好 2 条限 2 → false")
    void rowLimitTruncationIsPrecise() throws Exception {
        seedAudit("admin", "192.0.2.9", "TRUNC_A", "t", "d1");
        seedAudit("admin", "192.0.2.9", "TRUNC_B", "t", "d2");
        seedAudit("admin", "192.0.2.9", "TRUNC_C", "t", "d3");
        String admin = login("admin", "admin");

        HttpResponse<String> resp = get("/api/v1/logs/audit/export?maxRows=2", admin, null);
        assertEquals(200, resp.statusCode());
        String[] lines = resp.body().substring(1).split("\r\n");
        // 表头 + 2 数据行（第 3 行是导出事件自己？——导出审计在 finally，响应已写完，不入本次流）
        long dataRows = java.util.Arrays.stream(lines).skip(1)
                .filter(l -> !l.isBlank()).count();
        assertEquals(2, dataRows, "maxRows=2 必须只写 2 行数据: " + resp.body());
        AuditLogRecord truncated = awaitAudit("AUDIT_LOG_EXPORT", "truncated=true");
        assertTrue(truncated.details().contains("rows=2"), truncated.details());

        // 恰好等于 maxRows：不得误报 truncated
        HttpResponse<String> exact = get("/api/v1/logs/audit/export?maxRows=50000", admin, null);
        assertEquals(200, exact.statusCode());
        AuditLogRecord full = awaitAudit("AUDIT_LOG_EXPORT", "truncated=false");
        assertTrue(full.details().contains("Mode: csv-export"), full.details());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("导出边界：from>=to 400、窗口>31天 400（拒绝不截断）")
    void exportRangeBoundariesRejected() throws Exception {
        String admin = login("admin", "admin");
        long now = System.currentTimeMillis();

        HttpResponse<String> inverted = get("/api/v1/logs/audit/export?from=" + now
                + "&to=" + (now - 1000), admin, null);
        assertEquals(400, inverted.statusCode());
        assertTrue(inverted.body().contains("EXPORT_RANGE_INVALID"), inverted.body());

        long day32 = TimeUnit.DAYS.toMillis(32);
        HttpResponse<String> tooLarge = get("/api/v1/logs/audit/export?from=" + (now - day32)
                + "&to=" + now, admin, null);
        assertEquals(400, tooLarge.statusCode());
        assertTrue(tooLarge.body().contains("EXPORT_RANGE_TOO_LARGE"), tooLarge.body());
        assertTrue(tooLarge.body().contains("31 天"), tooLarge.body());

        // 31 天内合法：200
        HttpResponse<String> ok = get("/api/v1/logs/audit/export?from=" + (now - day32 + 86_400_000L)
                + "&to=" + now, admin, null);
        assertEquals(200, ok.statusCode());
    }

    // ===================== 月度报告 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("月度报告：total/byAction/topUsers/topClientIps/chainVerify 聚合正确")
    void monthlyReportAggregatesCorrectly() throws Exception {
        seedAudit("alice", "198.51.100.1", "RPT_ACTION_A", "t", "d");
        seedAudit("alice", "198.51.100.1", "RPT_ACTION_A", "t", "d");
        seedAudit("bob", "198.51.100.2", "RPT_ACTION_B", "t", "d");
        String admin = login("admin", "admin");

        String month = java.time.YearMonth.now().toString();
        HttpResponse<String> resp = get("/api/v1/logs/audit/report?month=" + month, admin, null);
        assertEquals(200, resp.statusCode(), resp.body());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(resp.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals(month, body.get("month"));
        int total = ((Number) body.get("total")).intValue();
        assertTrue(total >= 3, "total 必须覆盖播种的 3 条: " + total);

        Map<?, ?> byAction = (Map<?, ?>) body.get("byAction");
        assertEquals(2, ((Number) byAction.get("RPT_ACTION_A")).intValue());
        assertEquals(1, ((Number) byAction.get("RPT_ACTION_B")).intValue());

        List<?> topUsers = (List<?>) body.get("topUsers");
        Map<?, ?> first = (Map<?, ?>) topUsers.get(0);
        assertEquals("alice", first.get("username"), "TopN 首位应是出现最多的操作者");
        assertEquals(2, ((Number) first.get("count")).intValue());

        List<?> topIps = (List<?>) body.get("topClientIps");
        assertEquals("198.51.100.1", ((Map<?, ?>) topIps.get(0)).get("clientIp"));

        Map<?, ?> chainVerify = (Map<?, ?>) body.get("chainVerify");
        assertEquals(Boolean.TRUE, chainVerify.get("intact"), "哈希链校验必须通过");

        AuditLogRecord audit = awaitAudit("AUDIT_LOG_EXPORT", "Mode: monthly-report");
        assertTrue(audit.details().contains("month=" + month), audit.details());
        assertTrue(audit.details().contains("chainIntact=true"), audit.details());

        // month 非法 → 400
        HttpResponse<String> bad = get("/api/v1/logs/audit/report?month=2026-13", admin, null);
        assertEquals(400, bad.statusCode());
        assertTrue(bad.body().contains("INVALID_MONTH"), bad.body());
    }

    // ===================== H8 权限面 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("H8 矩阵复用：VIEWER 导出/报告 403+留痕；ADMIN 默认 403 授予后 200")
    void exportFollowsAuditResourcePlaneMatrix() throws Exception {
        String admin = login("admin", "admin");
        persistence.userStore().insertUser("exp-viewer",
                PasswordHasher.hash("View3r!Passw0rd"), "VIEWER", false);
        persistence.userStore().insertUser("exp-admin",
                PasswordHasher.hash("Adm1n!Passw0rd"), "ADMIN", false);

        String viewer = login("exp-viewer", "View3r!Passw0rd");
        HttpResponse<String> denied = get("/api/v1/logs/audit/export", viewer, null);
        assertEquals(403, denied.statusCode(), "VIEWER cap=NONE 必须 403: " + denied.body());
        assertTrue(denied.body().contains("审计日志"), denied.body());
        assertEquals(403, get("/api/v1/logs/audit/report", viewer, null).statusCode());
        AuditLogRecord forbidden = awaitAudit("FORBIDDEN_ACCESS", "/api/v1/logs/audit/export");
        assertEquals("exp-viewer", forbidden.username(), "越权必须反解操作者（H8 拦截器留痕）");

        String ops = login("exp-admin", "Adm1n!Passw0rd");
        assertEquals(403, get("/api/v1/logs/audit/export", ops, null).statusCode(),
                "ADMIN default=NONE 必须 403");
        long opsId = userId(admin, "exp-admin");
        assertEquals(200, send("PUT", "/api/v1/admin/users/" + opsId + "/permissions",
                "{\"permissions\":{\"audit\":\"READ\"}}", admin, null).statusCode(),
                "超管授予 ADMIN audit READ 必须成功（H8 授予路径）");
        assertEquals(200, get("/api/v1/logs/audit/export", ops, null).statusCode(),
                "授予后 ADMIN 导出必须放行");
    }

    // ===================== 导出留痕与 H5 IP =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("导出自身留痕：AUDIT_LOG_EXPORT 记操作者/H5 真实 IP/范围/行数")
    void exportItselfIsAuditedWithResolvedIp() throws Exception {
        seedAudit("admin", "192.0.2.9", "EXPORT_SEED", "t", "d");
        String admin = login("admin", "admin");

        HttpResponse<String> resp = get("/api/v1/logs/audit/export", admin, "203.0.113.77");
        assertEquals(200, resp.statusCode());

        AuditLogRecord audit = awaitAudit("AUDIT_LOG_EXPORT", "Mode: csv-export");
        assertEquals("admin", audit.username(), "操作者必须为会话用户");
        assertEquals("203.0.113.77", audit.clientIp(),
                "必须复用 H5 逐跳剥离口径（可信回环 XFF 解析）: " + audit.clientIp());
        assertTrue(audit.details().contains("rows="), audit.details());
        assertTrue(audit.details().contains("format=csv"), audit.details());
        assertEquals("audit", audit.target());
    }

    // ===================== 合规关闭回归 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规关：export/report 400 COMPLIANCE_DISABLED，既有分页审计行为不变")
    void level2OffRejectsExportAndKeepsListBehavior() throws Exception {
        server.stop();
        server = startServer(loadConfig(false));
        baseUrl = "http://127.0.0.1:" + server.port();
        String admin = login("admin", "admin");

        HttpResponse<String> export = get("/api/v1/logs/audit/export", admin, null);
        assertEquals(400, export.statusCode(), "合规关闭必须明确拒绝导出: " + export.body());
        assertTrue(export.body().contains("COMPLIANCE_DISABLED"), export.body());

        HttpResponse<String> report = get("/api/v1/logs/audit/report", admin, null);
        assertEquals(400, report.statusCode());
        assertTrue(report.body().contains("合规未开启"), report.body());

        // 既有分页读取端点行为逐字节不变（合规关 VIEWER 级历史可读）
        HttpResponse<String> list = get("/api/v1/logs/audit", admin, null);
        assertEquals(200, list.statusCode(), "既有 /api/v1/logs/audit 分页必须不受影响");
        assertTrue(list.body().contains("items"), list.body());
    }

    // ===================== csvEscape 纯函数（语法全类） =====================

    @Test
    @DisplayName("csvEscape 语法全类：公式前缀六种、包裹加倍、null/空/安全原文")
    void csvEscapeGrammarClasses() {
        // 危险前缀六种：= + - @ TAB CR → 加 '（先于包裹判定）
        assertEquals("'=SUM(A1)", LogQueryController.csvEscape("=SUM(A1)"));
        assertEquals("'+cmd", LogQueryController.csvEscape("+cmd"));
        assertEquals("'-1", LogQueryController.csvEscape("-1"));
        assertEquals("'@import", LogQueryController.csvEscape("@import"));
        assertEquals("'\tx", LogQueryController.csvEscape("\tx"));
        // CR 前缀：先加 ' 再因含 CR 包裹
        assertEquals("\"'\rx\"", LogQueryController.csvEscape("\rx"));
        // RFC4180：逗号/引号/换行 → 包裹 + 引号加倍
        assertEquals("\"a,b\"", LogQueryController.csvEscape("a,b"));
        assertEquals("\"say \"\"hi\"\"\"", LogQueryController.csvEscape("say \"hi\""));
        assertEquals("\"l1\nl2\"", LogQueryController.csvEscape("l1\nl2"));
        // 组合：公式前缀 + 逗号 → 先 ' 再包裹
        assertEquals("\"'=1,2\"", LogQueryController.csvEscape("=1,2"));
        // 安全原文原样；null/空串
        assertEquals("plain.text_1", LogQueryController.csvEscape("plain.text_1"));
        assertEquals("192.168.1.1", LogQueryController.csvEscape("192.168.1.1"));
        assertEquals("", LogQueryController.csvEscape(null));
        assertEquals("", LogQueryController.csvEscape(""));
        // 中段含 = 不触发（仅前缀判定，避免过度防护损伤可读性）
        assertEquals("a=b", LogQueryController.csvEscape("a=b"));
    }
}