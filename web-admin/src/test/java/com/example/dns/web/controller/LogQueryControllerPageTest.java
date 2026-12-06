/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web.controller;

import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 日志看板分页接口 {@code GET /api/v1/logs} 测试：真实 HttpServer（端口 0）+
 * 独立 SQLite 文件，绕开异步刷盘用 JDBC 直插带显式时间戳的种子数据。
 *
 * <p>需求验收点全覆盖：
 * <ul>
 *   <li>构造 105 条，{@code limit=50&offset=100} → 只返回 5 条且 {@code total=105}；</li>
 *   <li>{@code limit=1000} → 服务端强制截断为 100；</li>
 *   <li>缺 {@code from} → 默认最近 1h 窗口，COUNT 不带无条件全表；</li>
 *   <li>ALL 视图只聚合 error+slow（audit 不混入），行带 {@code logType}；</li>
 *   <li>关键字 LIKE 贯通；非法 type 400。</li>
 * </ul>
 */
class LogQueryControllerPageTest {

    private static final long HOUR_MS = 3_600_000L;

    @TempDir
    Path tempDir;

    private SqlitePersistenceService service;
    private HttpServer server;
    private HttpClient http;
    private String baseUrl;
    private String token;

    @BeforeEach
    void setUp() throws Exception {
        service = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .open();
        AuthService auth = new AuthService("admin", "admin");
        HttpRouter router = new HttpRouter(auth);
        new LogQueryController(service).register(router);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", router::dispatch);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        token = auth.login("admin", "admin").token();
        http = HttpClient.newHttpClient();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
        if (service != null) {
            service.close();
        }
    }

    // ---------------------------------------------------------------- 用例

    // Test scenario: 需求核心断言——105 条 error 种子数据，limit=50&offset=100
    // 只应返回尾部 5 条（第 101~105 新），total 必须来自独立 COUNT=105。
    @Test
    @DisplayName("limit=50&offset=100：物理分页只回 5 条且 total=105")
    void deepPageReturnsRemainderOnly() throws Exception {
        long now = System.currentTimeMillis();
        insertErrors(now, 105);

        Map<String, Object> body = getJson("/api/v1/logs?type=error"
                + "&limit=50&offset=100&from=" + (now - HOUR_MS) + "&to=" + now);
        assertEquals(105L, number(body, "total").longValue(), "total 必须等于全量条数");
        List<?> rows = rows(body);
        assertEquals(5, rows.size(), "尾部页只应有 5 条");
        assertEquals(50, number(body, "limit").intValue());
        assertEquals(100, number(body, "offset").intValue());
        // 时间降序：offset=100 起点是 ts 第 101 新（i=100 → err-100）
        assertEquals("err-100", first(rowAt(rows, 0)).get("message"));
    }

    // Test scenario: 性能雷区 3——URL 强改 limit=10000，后端必须截断为 100，
    // 且回显的 limit 即生效值（前端据此校正页大小）。
    @Test
    @DisplayName("limit=1000 被强制截断为 100")
    void oversizedLimitIsClampedTo100() throws Exception {
        long now = System.currentTimeMillis();
        insertErrors(now, 105);

        Map<String, Object> body = getJson("/api/v1/logs?type=error"
                + "&limit=1000&offset=0&from=" + (now - HOUR_MS) + "&to=" + now);
        assertEquals(100, number(body, "limit").intValue(), "超过硬上限一律截为 100");
        assertEquals(100, rows(body).size());
        assertEquals(105L, number(body, "total").longValue(), "截断 limit 不影响 total");
    }

    // Test scenario: 性能雷区 2 落地——请求不带 from 时服务端强制「最近 1h」，
    // 35 天前的 10 条老数据既不进 rows 也不进 COUNT。
    @Test
    @DisplayName("缺 from：默认 1h 窗口，老数据不参与 COUNT")
    void missingFromDefaultsToOneHourWindow() throws Exception {
        long now = System.currentTimeMillis();
        insertErrors(now, 100);                     // 全部落在最近 100 秒内
        insertErrorsAt(now - 35 * HOUR_MS * 24, 10, "old-"); // 35 天前 10 条

        Map<String, Object> body = getJson("/api/v1/logs?type=error&limit=100");
        assertEquals(100L, number(body, "total").longValue(), "默认窗口必须排除窗口外旧行");
        assertEquals(100, rows(body).size());
    }

    // Test scenario: 性能雷区 1 落地——type 缺省/all 时只聚合 error+slow 两表
    // （受行数上限约束的双分支 UNION），行携带 logType 标记，audit 绝不混入。
    @Test
    @DisplayName("ALL 视图：error+slow 合并且带 logType，audit 不参与")
    void allTypeMergesErrorAndSlowOnly() throws Exception {
        long now = System.currentTimeMillis();
        insertErrors(now, 3);
        insertSlows(now - 2_000L, 2);
        insertAudits(now, 4);

        Map<String, Object> body = getJson("/api/v1/logs?limit=100"
                + "&from=" + (now - HOUR_MS) + "&to=" + now);
        assertEquals("all", body.get("type"));
        assertEquals(5L, number(body, "total").longValue(), "ALL 总数 = error + slow（audit 除外）");
        Map<String, Integer> byLogType = new HashMap<>();
        for (Object row : rows(body)) {
            String logType = String.valueOf(asMap(row).get("logType"));
            byLogType.merge(logType, 1, Integer::sum);
        }
        assertEquals(Map.of("ERROR", 3, "SLOW", 2), byLogType);
    }

    // Test scenario: keyword LIKE 贯通统一视图两个分支——error 分支命中
    // exception_class、slow 分支命中 domain，各分支独立过滤，total 只计命中行。
    @Test
    @DisplayName("关键字过滤贯通 all 两分支")
    void keywordAppliesToBothUnifiedBranches() throws Exception {
        long now = System.currentTimeMillis();
        insertErrors(now, 3);         // exception_class=java.io.IOException，message=err-i
        insertSlows(now - 1_000L, 2); // domain=slow-i.example.com

        Map<String, Object> errorBranch = getJson("/api/v1/logs?keyword=IOException"
                + "&from=" + (now - HOUR_MS) + "&to=" + now);
        assertEquals(3L, number(errorBranch, "total").longValue(), "异常类关键字只应留下 3 条 error");
        for (Object row : rows(errorBranch)) {
            assertEquals("ERROR", asMap(row).get("logType"));
        }

        Map<String, Object> slowBranch = getJson("/api/v1/logs?keyword=slow-1"
                + "&from=" + (now - HOUR_MS) + "&to=" + now);
        assertEquals(1L, number(slowBranch, "total").longValue(), "域名关键字只应命中 1 条 slow");
        assertEquals("SLOW", rowAt(rows(slowBranch), 0).get("logType"));
    }

    // Test scenario: 非法 type 必须 400，而不是静默 fallback 全表。
    @Test
    @DisplayName("非法 type 返回 400 UNKNOWN_LOG_TYPE")
    void unknownTypeRejected() throws Exception {
        HttpResponse<String> response = send("/api/v1/logs?type=nope");
        assertEquals(400, response.statusCode(), response.body());
        Map<String, Object> body = jsonOf(response);
        assertEquals("UNKNOWN_LOG_TYPE", body.get("code"));
    }

    // Test scenario: 日志看板正文口径=解析日志（query_logs）。105 条种子，
    // limit=50&offset=100 → 尾页 5 条、total=105；行字段沿用早期
    // /api/queries 的 DTO camelCase（qname/clientAddress/status/reason 推导列）。
    @Test
    @DisplayName("type=query：解析日志物理分页 + 早期列口径")
    void queryTypePaginatesParseLogs() throws Exception {
        long now = System.currentTimeMillis();
        insertQueryLogs(now, 105);

        Map<String, Object> body = getJson("/api/v1/logs?type=query&limit=50&offset=100"
                + "&from=" + (now - HOUR_MS) + "&to=" + now);
        assertEquals(105L, number(body, "total").longValue(), "total 应为全部落盘解析日志");
        assertEquals("query", body.get("type"));
        List<?> rows = rows(body);
        assertEquals(5, rows.size(), "尾页只应有 5 条（第 101~105 新）");
        Map<String, Object> firstRow = rowAt(rows, 0);
        assertEquals("q-100.example.com", firstRow.get("qname"), "时间降序 offset=100 起点");
        assertEquals("PROCESSED", firstRow.get("status"), "NOERROR+未拦截 → PROCESSED（早期推导口径）");
        assertEquals("UDP", firstRow.get("protocol"));
        assertEquals("1.2.3.4", firstRow.get("answers"));
        assertEquals(Boolean.TRUE, firstRow.get("fromCache"));
        assertEquals("缓存命中", firstRow.get("reason"));

        Map<String, Object> keyword = getJson("/api/v1/logs?type=query&keyword=q-101.example.com"
                + "&from=" + (now - HOUR_MS) + "&to=" + now);
        assertEquals(1L, number(keyword, "total").longValue(), "域名关键字精确命中 1 条");
        assertEquals("q-101.example.com", rowAt(rows(keyword), 0).get("qname"));
    }

    // Test scenario: status/reason 推导列过滤（SQL 谓词与展示层推导同构）。
    // 混合种子 8 行覆盖 BLOCKED/PROCESSED/ERROR × 各原因分支，逐键断言 total 与行内容。
    @Test
    @DisplayName("status/reason 过滤：谓词与推导列同构，组合 AND 生效")
    void statusAndReasonFiltersDerivationAligned() throws Exception {
        long now = System.currentTimeMillis();
        insertMixedQueryLogs(now);
        String window = "&from=" + (now - HOUR_MS) + "&to=" + now;

        Map<String, Object> blocked = getJson("/api/v1/logs?type=query&status=BLOCKED" + window);
        assertEquals(2L, number(blocked, "total").longValue(), "BLOCKED 应命中 2 条拦截行");
        Map<String, Object> processed = getJson("/api/v1/logs?type=query&status=PROCESSED" + window);
        assertEquals(4L, number(processed, "total").longValue(), "PROCESSED = NOERROR/NXDOMAIN 未拦截 4 条");
        Map<String, Object> error = getJson("/api/v1/logs?type=query&status=ERROR" + window);
        assertEquals(2L, number(error, "total").longValue(), "ERROR = SERVFAIL/REFUSED 2 条");

        assertEquals(2L, number(getJson("/api/v1/logs?type=query&reason=FILTER" + window),
                "total").longValue(), "FILTER = 拦截 2 条");
        assertEquals(1L, number(getJson("/api/v1/logs?type=query&reason=CACHE" + window),
                "total").longValue(), "CACHE = 缓存命中 1 条");
        assertEquals(1L, number(getJson("/api/v1/logs?type=query&reason=UPSTREAM" + window),
                "total").longValue(), "UPSTREAM = 上游解析 1 条");
        assertEquals(1L, number(getJson("/api/v1/logs?type=query&reason=NxDOMAIN".replace("x", "X") + window),
                "total").longValue(), "NXDOMAIN = 域名不存在 1 条");
        assertEquals(1L, number(getJson("/api/v1/logs?type=query&reason=UPSTREAM_ERROR" + window),
                "total").longValue(), "UPSTREAM_ERROR = 上游异常 1 条");
        assertEquals(1L, number(getJson("/api/v1/logs?type=query&reason=REFUSED" + window),
                "total").longValue(), "REFUSED = 上游拒绝 1 条");
        assertEquals(1L, number(getJson("/api/v1/logs?type=query&reason=LOCAL" + window),
                "total").longValue(), "LOCAL = 本地应答 1 条");

        // 组合过滤：status=BLOCKED AND reason=CACHE 应为空集（拦截行 cached=0）
        Map<String, Object> combined = getJson(
                "/api/v1/logs?type=query&status=BLOCKED&reason=CACHE" + window);
        assertEquals(0L, number(combined, "total").longValue(), "AND 组合永假时应为 0");
        // 组合命中：status=BLOCKED AND reason=FILTER → 2 条
        assertEquals(2L, number(getJson(
                        "/api/v1/logs?type=query&status=BLOCKED&reason=FILTER" + window),
                "total").longValue(), "BLOCKED+FILTER 组合应命中 2 条");

        // keyword 与 status 组合：拦截行域名 ads.example.com 精确命中 1 条
        Map<String, Object> keyword = getJson(
                "/api/v1/logs?type=query&keyword=ads.example.com&status=BLOCKED" + window);
        assertEquals(1L, number(keyword, "total").longValue(), "keyword+status 组合精确命中");
        assertEquals("ads.example.com", rowAt(rows(keyword), 0).get("qname"));
    }

    // Test scenario: 非法 status/reason 显式 400（不静默 fallback），且仅 type=query 可用。
    @Test
    @DisplayName("非法 status/reason 400；type=all 携带该参数 400")
    void invalidStatusOrReasonRejected() throws Exception {
        HttpResponse<String> badStatus = send("/api/v1/logs?type=query&status=FOO");
        assertEquals(400, badStatus.statusCode(), badStatus.body());
        assertEquals("INVALID_STATUS", jsonOf(badStatus).get("code"));

        HttpResponse<String> badReason = send("/api/v1/logs?type=query&reason=FOO");
        assertEquals(400, badReason.statusCode(), badReason.body());
        assertEquals("INVALID_REASON", jsonOf(badReason).get("code"));

        HttpResponse<String> wrongScope = send("/api/v1/logs?type=all&status=BLOCKED");
        assertEquals(400, wrongScope.statusCode(), wrongScope.body());
        assertEquals("INVALID_FILTER_SCOPE", jsonOf(wrongScope).get("code"));
    }

    // Test scenario: AI 拦截行置信度回显——query_logs.domain 为原始 QNAME（大写+尾点，
    // dnsjava 绝对形态口径），ai_dga_logs.domain 为归一化值；断言归一化反查命中、
    // 同域取最新一条、旧中文 matchedRule 兼容、非 AI 行/无日志行 null、from/to 同窗透传。
    @Test
    @DisplayName("type=query：AI 拦截行按归一化域名回查最新概率")
    void aiProbabilityEchoedByNormalizedDomain() throws Exception {
        long now = System.currentTimeMillis();
        // 拦截行①：大写+尾点 qname；AI 日志同域两行（0.55 → 0.989，必须取最新）
        insertQueryLogRow(now, "VuQenKmV-CTtyp.CN.", "AI_DGA_BLOCK", "AI 拦截（疑似 DGA）");
        insertAiDgaLogAt(now - 30_000L, "vuqenkmv-cttyp.cn", 0.55);
        insertAiDgaLogAt(now - 10_000L, "vuqenkmv-cttyp.cn", 0.989);
        // 拦截行②：旧数据缺 cause_type，仅靠中文 matchedRule 口径命中
        insertQueryLogRow(now - 2_000L, "legacy-rule.example.com", "", "AI 拦截（疑似 DGA）");
        insertAiDgaLogAt(now - 3_000L, "legacy-rule.example.com", 0.91);
        // 对照③：域名归一化后与①同名，但 cause_type 非 AI → 必须 null（防止误挂概率）
        insertQueryLogRow(now - 4_000L, "vuqenkmv-cttyp.cn", "LOCAL_BLACKLIST", "||x^");
        // 对照④：AI 拦截但窗口内无 ai_dga_logs 行 → null
        insertQueryLogRow(now - 5_000L, "no-ailog.example.com", "AI_DGA_BLOCK", "AI 拦截（疑似 DGA）");
        // 窗口一致性对：2h 前的拦截行 + AI 日志（默认 1h 窗口对两者应同时不可见）
        insertQueryLogRow(now - 2 * HOUR_MS, "stale.example.com", "AI_DGA_BLOCK", "AI 拦截（疑似 DGA）");
        insertAiDgaLogAt(now - 2 * HOUR_MS, "stale.example.com", 0.77);

        Map<String, Object> body = getJson("/api/v1/logs?type=query&limit=100"
                + "&from=" + (now - HOUR_MS) + "&to=" + now);
        assertEquals(4L, number(body, "total").longValue(), "1h 窗口 4 行（stale 对在窗口外）");
        Map<String, Map<String, Object>> byQname = new HashMap<>();
        for (Object row : rows(body)) {
            Map<String, Object> map = asMap(row);
            byQname.put(String.valueOf(map.get("qname")), map);
        }
        assertEquals(0.989, ((Number) byQname.get("VuQenKmV-CTtyp.CN.").get("probability"))
                .doubleValue(), 1e-9, "大写带尾点 qname 必须归一化命中并取同域最新概率");
        assertEquals(0.91, ((Number) byQname.get("legacy-rule.example.com").get("probability"))
                .doubleValue(), 1e-9, "无 cause_type 的旧行按中文 matchedRule 口径命中");
        org.junit.jupiter.api.Assertions.assertNull(
                byQname.get("vuqenkmv-cttyp.cn").get("probability"), "非 AI 拦截行不得回显概率");
        org.junit.jupiter.api.Assertions.assertNull(
                byQname.get("no-ailog.example.com").get("probability"),
                "无 AI 日志命中行必须 null（前端负责渲染 '-' 而非 0.0%）");

        Map<String, Object> wide = getJson("/api/v1/logs?type=query&limit=100"
                + "&keyword=stale.example.com&from=" + (now - 3 * HOUR_MS) + "&to=" + now);
        assertEquals(1L, number(wide, "total").longValue());
        assertEquals("stale.example.com", rowAt(rows(wide), 0).get("qname"));
        assertEquals(0.77, ((Number) rowAt(rows(wide), 0).get("probability")).doubleValue(), 1e-9,
                "更宽窗口 from/to 必须同窗透传 AI 日志回查（窗口一致性）");
    }

    // ---------------------------------------------------------------- 数据种子

    /** 以 desc 语义插入：i=0 最新（ts=now），ts 递减 1 秒步进，全部落在 1h 窗口内。 */
    private void insertErrors(long now, int count) throws SQLException {
        insertErrorsAt(now, count, "err-");
    }

    private void insertErrorsAt(long latestTs, int count, String prefix) throws SQLException {
        withConnection(connection -> {
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO error_logs (timestamp, level, exception_class, message)"
                            + " VALUES (?,?,?,?)")) {
                for (int i = 0; i < count; i++) {
                    ps.setLong(1, latestTs - i * 1_000L);
                    ps.setString(2, "ERROR");
                    ps.setString(3, "java.io.IOException");
                    ps.setString(4, prefix + i);
                    ps.addBatch();
                }
                ps.executeBatch();
            }
        });
    }

    private void insertSlows(long latestTs, int count) throws SQLException {
        withConnection(connection -> {
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO slow_logs (timestamp, client_ip, domain, type, elapsed_ms)"
                            + " VALUES (?,?,?,?,?)")) {
                for (int i = 0; i < count; i++) {
                    ps.setLong(1, latestTs - i * 500L);
                    ps.setString(2, "192.0.2.1");
                    ps.setString(3, "slow-" + i + ".example.com");
                    ps.setString(4, "A");
                    ps.setLong(5, 700 + i);
                    ps.addBatch();
                }
                ps.executeBatch();
            }
        });
    }

    /** 审计种子：验证 ALL 视图不混入 audit_logs（无 logType 列即被排除）。 */
    private void insertAudits(long latestTs, int count) throws SQLException {
        withConnection(connection -> {
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO audit_logs (timestamp, username, client_ip, action, target, details)"
                            + " VALUES (?,?,?,?,?,?)")) {
                for (int i = 0; i < count; i++) {
                    ps.setLong(1, latestTs - i * 1_000L);
                    ps.setString(2, "admin");
                    ps.setString(3, "127.0.0.1");
                    ps.setString(4, "CONFIG_UPDATE");
                    ps.setString(5, "server");
                    ps.setString(6, "audit-" + i);
                    ps.addBatch();
                }
                ps.executeBatch();
            }
        });
    }

    /** 解析日志种子：blocked 仅首行、cached 仅非 blocked 行，覆盖三种 status/reason 推导分支。 */
    private void insertQueryLogs(long latestTs, int count) throws SQLException {
        withConnection(connection -> {
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO query_logs (timestamp, client_ip, domain, type, rcode,"
                            + " elapsed_ms, matched_rule, blocked, cached, upstream, protocol, answers)"
                            + " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")) {
                for (int i = 0; i < count; i++) {
                    ps.setLong(1, latestTs - i * 1_000L);
                    ps.setString(2, "192.0.2.10");
                    ps.setString(3, "q-" + i + ".example.com");
                    ps.setString(4, "A");
                    ps.setString(5, "NOERROR");
                    ps.setLong(6, 12);
                    ps.setString(7, "");
                    ps.setInt(8, i == 0 ? 1 : 0);
                    ps.setInt(9, i == 0 ? 0 : 1);
                    ps.setString(10, "223.5.5.5:53");
                    ps.setString(11, "UDP");
                    ps.setString(12, "1.2.3.4");
                    ps.addBatch();
                }
                ps.executeBatch();
            }
        });
    }

    /** query_logs 单行种子（含 cause_type 列），AI 概率回显用例专用。 */
    private void insertQueryLogRow(long ts, String domain, String causeType, String matchedRule)
            throws SQLException {
        withConnection(connection -> {
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO query_logs (timestamp, client_ip, domain, type, rcode,"
                            + " elapsed_ms, matched_rule, blocked, cached, upstream, protocol, answers,"
                            + " cause_type) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")) {
                ps.setLong(1, ts);
                ps.setString(2, "192.0.2.30");
                ps.setString(3, domain);
                ps.setString(4, "A");
                ps.setString(5, "NXDOMAIN");
                ps.setLong(6, 5);
                ps.setString(7, matchedRule);
                ps.setInt(8, 1);
                ps.setInt(9, 0);
                ps.setString(10, "");
                ps.setString(11, "UDP");
                ps.setString(12, "");
                ps.setString(13, causeType);
                ps.executeUpdate();
            }
        });
    }

    /** ai_dga_logs 专用种子：显式时间戳 + 归一化域名 + 概率（绕开异步刷盘竞态）。 */
    private void insertAiDgaLogAt(long ts, String domain, double probability) throws SQLException {
        withConnection(connection -> {
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO ai_dga_logs (timestamp, client_ip, domain, probability)"
                            + " VALUES (?,?,?,?)")) {
                ps.setLong(1, ts);
                ps.setString(2, "192.0.2.30");
                ps.setString(3, domain);
                ps.setDouble(4, probability);
                ps.executeUpdate();
            }
        });
    }

    /**
     * 解析日志混合种子（8 行，status/reason 推导全分支覆盖）：
     * <ol>
     *   <li>blocked + NXDOMAIN + matched_rule → BLOCKED / 命中拦截规则 ||ads.com^；</li>
     *   <li>blocked + NOERROR → BLOCKED / 命中拦截规则；</li>
     *   <li>cached + NOERROR → PROCESSED / 缓存命中；</li>
     *   <li>upstream 非空 + NOERROR → PROCESSED / 上游解析；</li>
     *   <li>SERVFAIL → ERROR / 上游异常 SERVFAIL；</li>
     *   <li>NXDOMAIN 未拦截 → PROCESSED / 域名不存在；</li>
     *   <li>REFUSED → ERROR / 上游拒绝；</li>
     *   <li>NOERROR + upstream 空 → PROCESSED / 本地应答。</li>
     * </ol>
     */
    private void insertMixedQueryLogs(long latestTs) throws SQLException {
        withConnection(connection -> {
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO query_logs (timestamp, client_ip, domain, type, rcode,"
                            + " elapsed_ms, matched_rule, blocked, cached, upstream, protocol, answers)"
                            + " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")) {
                String[][] rows = {
                        {"1", "ads.example.com", "A", "NXDOMAIN", "||ads.com^", "1", "0", "223.5.5.5:53"},
                        {"2", "blocked-noerror.example.com", "A", "NOERROR", "", "1", "0", "223.5.5.5:53"},
                        {"3", "cached.example.com", "A", "NOERROR", "", "0", "1", "223.5.5.5:53"},
                        {"4", "upstream.example.com", "A", "NOERROR", "", "0", "0", "114.114.115.115:53"},
                        {"5", "servfail.example.com", "A", "SERVFAIL", "", "0", "0", "114.114.115.115:53"},
                        {"6", "nxdomain.example.com", "A", "NXDOMAIN", "", "0", "0", ""},
                        {"7", "refused.example.com", "A", "REFUSED", "", "0", "0", "114.114.115.115:53"},
                        {"8", "local.example.com", "A", "NOERROR", "", "0", "0", ""}
                };
                for (int i = 0; i < rows.length; i++) {
                    String[] row = rows[i];
                    ps.setLong(1, latestTs - i * 1_000L);
                    ps.setString(2, "192.0.2.20");
                    ps.setString(3, row[1]);
                    ps.setString(4, row[2]);
                    ps.setString(5, row[3]);
                    ps.setLong(6, 20);
                    ps.setString(7, row[4]);
                    ps.setInt(8, row[5].equals("1") ? 1 : 0);
                    ps.setInt(9, row[6].equals("1") ? 1 : 0);
                    ps.setString(10, row[7]);
                    ps.setString(11, "UDP");
                    ps.setString(12, "1.2.3.4");
                    ps.addBatch();
                }
                ps.executeBatch();
            }
        });
    }

    /** 独立短连接写种子数据（主服务连接空闲期，WAL 下无Busy竞争；busy_timeout 兜底）。 */
    private void withConnection(SqlBody body) throws SQLException {
        try (Connection connection = DriverManager.getConnection(
                "jdbc:sqlite:" + tempDir.resolve("yiandns.db"))) {
            try (Statement st = connection.createStatement()) {
                st.execute("PRAGMA busy_timeout=5000");
            }
            connection.setAutoCommit(false);
            body.apply(connection);
            connection.commit();
            connection.setAutoCommit(true);
        }
    }

    @FunctionalInterface
    private interface SqlBody {
        void apply(Connection connection) throws SQLException;
    }

    // ---------------------------------------------------------------- HTTP 辅助

    private Map<String, Object> getJson(String path) throws IOException, InterruptedException {
        HttpResponse<String> response = send(path);
        assertEquals(200, response.statusCode(), response.body());
        return jsonOf(response);
    }

    private HttpResponse<String> send(String path) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static Map<String, Object> jsonOf(HttpResponse<String> response) throws IOException {
        return JsonSupport.readMap(new ByteArrayInputStream(
                response.body().getBytes(StandardCharsets.UTF_8)));
    }

    private static Number number(Map<String, Object> body, String field) {
        Object value = body.get(field);
        assertTrue(value instanceof Number, "字段 " + field + " 应为数值: " + value);
        return (Number) value;
    }

    private static List<?> rows(Map<String, Object> body) {
        Object value = body.get("rows");
        assertTrue(value instanceof List, "rows 应为数组: " + value);
        return (List<?>) value;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> rowAt(List<?> rows, int index) {
        return (Map<String, Object>) rows.get(index);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object value) {
        return (Map<String, Object>) value;
    }

    private static Map<String, Object> first(Map<String, Object> row) {
        return row;
    }
}