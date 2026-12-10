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

import com.example.dns.storage.MetricsPredictDao;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.PredictionSource;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.http.HttpRouter;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 流量看板两端点端到端测试（真实 HttpServer + 临时 SQLite + JDBC 种子直插）：
 * GET /api/v1/stats（24h 小时真实量 + 客户端 IP Top5）与
 * GET /api/v1/metrics/predict/history（同目标取最新、未启用持久化时 503）。
 */
class TrafficStatsControllerTest {

    private static final long HOUR = 3_600_000L;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path dir;

    private SqlitePersistenceService persistence;
    private HttpServer server;
    private String bearer;
    private final HttpClient client = HttpClient.newHttpClient();

    @BeforeEach
    void start() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(dir.resolve("board.db"))
                .cleanupOnStartup(false)
                // 关闭异步回填，用例在 seed 后显式触发同步回填，保证查询前桶就绪
                .queryHourBackfillOnStartup(false)
                .open();
        AuthService auth = new AuthService("admin", "admin");
        HttpRouter router = new HttpRouter(auth);
        new TrafficStatsController(persistence).register(router);
        new MetricsPredictController(
                () -> new PredictionSource.PredictionView(1_250_000L, true, 0.85),
                persistence).register(router);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.createContext("/", router::dispatch);
        server.start();
        bearer = auth.login("admin", "admin").token();
    }

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
        if (persistence != null) {
            persistence.close();
        }
    }

    private JsonNode get(String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(
                        "http://127.0.0.1:" + server.getAddress().getPort() + path))
                .header("Authorization", "Bearer " + bearer)
                .GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), path);
        return MAPPER.readTree(response.body());
    }

    private void insertHour(long bucket, long count) throws Exception {
        persistence.storage().executeWrite(c -> {
            try (var ps = c.prepareStatement(
                    "INSERT OR REPLACE INTO metrics_hourly_traffic"
                            + " (hour_bucket, query_count, updated_at) VALUES (?,?,?)")) {
                ps.setLong(1, bucket);
                ps.setLong(2, count);
                ps.setLong(3, System.currentTimeMillis());
                return ps.executeUpdate();
            }
        });
    }

    private void insertPrediction(long predictedAt, long target, long count) throws Exception {
        persistence.storage().executeWrite(c -> {
            try (var ps = c.prepareStatement(
                    "INSERT INTO metrics_prediction (predicted_at_ms, target_hour_bucket,"
                            + " predicted_hourly_count, warning, confidence, model_version)"
                            + " VALUES (?,?,?,?,?,?)")) {
                ps.setLong(1, predictedAt);
                ps.setLong(2, target);
                ps.setLong(3, count);
                ps.setInt(4, 1);
                ps.setDouble(5, 0.85);
                ps.setString(6, "v1");
                return ps.executeUpdate();
            }
        });
    }

    private void insertLog(long timestampMs, String ip) throws Exception {
        persistence.storage().executeWrite(c -> {
            try (var ps = c.prepareStatement(
                    "INSERT INTO query_logs (timestamp, client_ip, domain, type, rcode,"
                            + " elapsed_ms, matched_rule, blocked, cached, upstream, protocol, answers)"
                            + " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")) {
                ps.setLong(1, timestampMs);
                ps.setString(2, ip);
                ps.setString(3, "example.com");
                ps.setString(4, "A");
                ps.setString(5, "NOERROR");
                ps.setLong(6, 5L);
                ps.setString(7, "");
                ps.setInt(8, 0);
                ps.setInt(9, 0);
                ps.setString(10, "9.9.9.9");
                ps.setString(11, "UDP");
                ps.setString(12, "");
                return ps.executeUpdate();
            }
        });
    }

    @Test
    @DisplayName("GET /api/v1/stats 返回 24h 小时量与客户端 Top 榜")
    void statsReturnsHourlyAndTopClients() throws Exception {
        long anchor = System.currentTimeMillis() / HOUR * HOUR;
        long now = System.currentTimeMillis();
        insertHour(anchor - 2 * HOUR, 100L);
        insertHour(anchor - HOUR, 200L);
        insertHour(anchor, 50L);
        insertHour(anchor - 30 * HOUR, 9_999L);      // 窗口外
        insertLog(now - HOUR, "2001:db8::1");
        insertLog(now - HOUR, "2001:db8::1");
        insertLog(now - HOUR, "10.0.0.2");
        // 把 query_logs 明细聚合进 IP 小时桶（生产为后台回填；此处显式触发）
        persistence.backfillQueryHourNow();

        JsonNode body = get("/api/v1/stats");
        JsonNode hourly = body.get("hourlyTraffic");
        assertEquals(3, hourly.size(), "30h 前的桶不得混入");
        assertTrue(hourly.get(0).get("hourBucket").asLong()
                <= hourly.get(1).get("hourBucket").asLong(), "按时间升序");
        assertEquals(100L, hourly.get(0).get("queryCount").asLong());

        JsonNode top = body.get("topClients");
        assertEquals(2, top.size());
        assertEquals("2001:db8::1", top.get(0).get("clientIp").asText());
        assertEquals(2L, top.get(0).get("hits").asLong());
    }

    @Test
    @DisplayName("GET /api/v1/metrics/predict/history 返回去重后的 24h 预测点")
    void predictHistoryReturnsLatestPerTarget() throws Exception {
        long anchor = System.currentTimeMillis() / HOUR * HOUR;
        long now = System.currentTimeMillis();
        insertPrediction(now - 7_200_000L, anchor - HOUR, 800L);
        insertPrediction(now - 3_600_000L, anchor - HOUR, 900L);
        insertPrediction(now, anchor, 1_100L);
        insertPrediction(now - 30 * HOUR, anchor - 30 * HOUR, 1L);   // 窗口外

        JsonNode body = get("/api/v1/metrics/predict/history");
        JsonNode points = body.get("points");
        assertEquals(2, points.size(), "同目标取最新、窗口外排除");
        assertEquals(anchor, points.get(0).get("targetHourBucket").asLong());
        assertEquals(1_100L, points.get(0).get("predictedHourlyCount").asLong());
        assertEquals(900L, points.get(1).get("predictedHourlyCount").asLong());
        assertTrue(points.get(0).get("confidence").asDouble() > 0);
    }

    @Test
    @DisplayName("未启用 SQLite 持久化时两端点分别降级 503")
    void nullPersistenceDegradesTo503() throws Exception {
        AuthService auth = new AuthService("admin", "admin");
        HttpRouter router = new HttpRouter(auth);
        new TrafficStatsController(null).register(router);
        new MetricsPredictController(() -> new PredictionSource.PredictionView(1L, false, 0.5),
                null).register(router);
        HttpServer standalone = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        standalone.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        standalone.createContext("/", router::dispatch);
        standalone.start();
        try {
            String token = auth.login("admin", "admin").token();
            HttpClient plain = HttpClient.newHttpClient();
            for (String path : new String[]{"/api/v1/stats",
                    "/api/v1/metrics/predict/history"}) {
                HttpRequest request = HttpRequest.newBuilder(URI.create(
                                "http://127.0.0.1:" + standalone.getAddress().getPort() + path))
                        .header("Authorization", "Bearer " + token)
                        .GET().build();
                HttpResponse<String> response =
                        plain.send(request, HttpResponse.BodyHandlers.ofString());
                assertEquals(503, response.statusCode(), path);
                assertTrue(response.body().contains("STATS_UNAVAILABLE"), path);
            }
            // 实时快照端点不受持久化缺失影响（内存来源）
            HttpRequest snapshot = HttpRequest.newBuilder(URI.create(
                            "http://127.0.0.1:" + standalone.getAddress().getPort()
                                    + "/api/v1/metrics/predict"))
                    .header("Authorization", "Bearer " + token)
                    .GET().build();
            HttpResponse<String> ok =
                    plain.send(snapshot, HttpResponse.BodyHandlers.ofString());
            assertEquals(200, ok.statusCode());
            assertFalse(ok.body().isBlank());
        } finally {
            standalone.stop(0);
        }
    }
}