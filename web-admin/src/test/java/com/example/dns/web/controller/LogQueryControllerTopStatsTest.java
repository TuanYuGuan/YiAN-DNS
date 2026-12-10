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

import com.example.dns.storage.DomainSld;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * AI 疑似威胁 Top5 聚合接口契约测试（真实 HttpServer 端到端）。
 */
class LogQueryControllerTopStatsTest {

    @TempDir
    Path tempDir;

    private SqlitePersistenceService service;
    private HttpServer server;
    private String baseUrl;
    private String token;
    private HttpClient http;

    @BeforeEach
    void setUp() throws Exception {
        service = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                // 关闭异步回填，用例在 seed 后显式触发同步回填，保证查询前桶就绪
                .sldMinuteBackfillOnStartup(false)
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

    /** 独立短连接写种子：sld 用与生产写路径一致的 DomainSld 计算，端到端验证归并口径。 */
    private void insert(long ts, String ip, String domain) throws SQLException {
        String sld = DomainSld.sld(domain);
        try (Connection connection = DriverManager.getConnection(
                "jdbc:sqlite:" + tempDir.resolve("yiandns.db"))) {
            try (Statement st = connection.createStatement()) {
                st.execute("PRAGMA busy_timeout=5000");
            }
            connection.setAutoCommit(false);
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO ai_dga_logs (timestamp, client_ip, domain, sld, probability)"
                            + " VALUES (?,?,?,?,?)")) {
                ps.setLong(1, ts);
                ps.setString(2, ip);
                ps.setString(3, domain);
                ps.setString(4, sld);
                ps.setDouble(5, 0.9);
                ps.executeUpdate();
            }
            connection.commit();
            connection.setAutoCommit(true);
        }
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

    private static Map<String, Long> toCountMap(List<?> items) {
        Map<String, Long> result = new LinkedHashMap<>();
        for (Object item : items) {
            Map<?, ?> row = (Map<?, ?>) item;
            result.put((String) row.get("name"), ((Number) row.get("value")).longValue());
        }
        return result;
    }

    @Test
    @DisplayName("Top5 聚合：a.b.com.cn 归并为 b.com.cn，IP 计数正确")
    void aggregatesTopStats() throws Exception {
        long now = System.currentTimeMillis();
        insert(now, "10.1.1.1", "a.b.com.cn");
        insert(now, "10.1.1.1", "sub.a.b.com.cn");
        insert(now, "10.1.1.2", "x.y.com.cn");
        insert(now, "10.1.1.3", "vqen.dy.zzcdnx.com");
        // 把历史明细聚合进分钟桶（生产为后台回填；此处显式触发以保证查询前桶就绪）
        service.backfillSldMinuteNow();

        HttpResponse<String> response = send(
                "/api/v1/logs/ai_dga/top_stats?from=" + (now - 1_000) + "&to=" + (now + 1_000));
        assertEquals(200, response.statusCode(), response.body());

        Map<String, Object> body = jsonOf(response);
        @SuppressWarnings("unchecked")
        List<Object> topDomains = (List<Object>) body.get("topDomains");
        @SuppressWarnings("unchecked")
        List<Object> topIps = (List<Object>) body.get("topIps");
        assertNotNull(topDomains);
        assertNotNull(topIps);

        Map<String, Long> domainCounts = toCountMap(topDomains);
        assertEquals(2L, domainCounts.get("b.com.cn"));
        assertEquals(1L, domainCounts.get("zzcdnx.com"));
        assertFalse(domainCounts.containsKey("com.cn"), "红线：绝不能简单取最后两段");

        Map<String, Long> ipCounts = toCountMap(topIps);
        assertEquals(2L, ipCounts.get("10.1.1.1"));
    }

    @Test
    @DisplayName("时间范围强制必传：缺 from/to 返回 400")
    void missingTimeRangeRejected() throws Exception {
        HttpResponse<String> response = send("/api/v1/logs/ai_dga/top_stats");
        assertEquals(400, response.statusCode(), response.body());
    }

    @Test
    @DisplayName("时间范围非法：from > to 返回 400")
    void invalidTimeRangeRejected() throws Exception {
        HttpResponse<String> response = send("/api/v1/logs/ai_dga/top_stats?from=2000&to=1000");
        assertEquals(400, response.statusCode(), response.body());
    }
}