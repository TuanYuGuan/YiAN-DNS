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

import com.example.dns.logging.QueryLogEntry;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.FailureKind;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.web.http.JsonSupport;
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
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebAdminServerTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private DnsConfigManager configManager;
    private QueryLogService queryLog;
    private InMemoryMetricsRegistry metrics;
    private PerformanceMetrics performanceMetrics;
    private ConnectionsTracker connections;
    private HttpClient client;
    private String baseUrl;
    private String token;
    private final AtomicInteger restartCalls = new AtomicInteger();
    private final AtomicInteger shutdownCalls = new AtomicInteger();

    @BeforeEach
    void setUp() throws Exception {
        configManager = DnsConfigManager.fromFiles();
        configManager.load();
        queryLog = QueryLogService.inMemory(1000);
        metrics = new InMemoryMetricsRegistry();
        performanceMetrics = new PerformanceMetrics();
        connections = new ConnectionsTracker();
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(metrics)
                .performanceMetrics(performanceMetrics)
                .queryLog(queryLog)
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(connections)
                .restartHandler(restartCalls::incrementAndGet)
                .shutdownHandler(shutdownCalls::incrementAndGet)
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
    }

    private String login(String user, String password) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", user, "password", password)),
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            return null;
        }
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        Object issued = body.get("token");
        assertNotNull(issued, "login 响应应包含 token");
        return issued.toString();
    }

    private HttpResponse<String> get(String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String path, String jsonBody) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token)
                .method(method, HttpRequest.BodyPublishers.ofString(
                        jsonBody == null ? "" : jsonBody, StandardCharsets.UTF_8))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void zoneEndpointsReturn503WhenDisabled() throws Exception {
        assertEquals(503, get("/api/v1/zones/status").statusCode(),
                "未注入 ZoneManager 时应明确返回 503，而不是空数据");
    }

    @Test
    void protectedEndpointsRejectRequestsWithoutToken() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/status"))
                .GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(401, response.statusCode());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals("UNAUTHORIZED", body.get("code"));
    }

    @Test
    void loginWithWrongPasswordReturns401() throws Exception {
        assertNull(login("admin", "wrong-password"));
    }

    @Test
    void statusEndpointReturnsDnsAndWebPortsSeparately() throws Exception {
        HttpResponse<String> response = get("/api/status");
        assertEquals(200, response.statusCode());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertNotNull(body.get("dnsUdpPort"), "状态应包含 DNS 监听端口");
        assertNotNull(body.get("webPort"), "状态应包含 Web 管理端口（与 DNS 端口分离）");
        assertNotNull(body.get("uptimeSeconds"));
        assertNotNull(body.get("cacheSize"), "状态应包含缓存实际条目数（随解析变化）");
        assertTrue(((Number) body.get("webPort")).intValue() > 0);
    }

    @Test
    void systemInfoEndpointReturnsRuntimeStatistics() throws Exception {
        HttpResponse<String> response = get("/api/system/info");
        assertEquals(200, response.statusCode());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertTrue(((Number) body.get("uptimeMillis")).longValue() > 0);
        assertTrue(((Number) body.get("threadCount")).intValue() > 0);
        assertTrue(((Number) body.get("heapUsedBytes")).longValue() > 0);
        assertNotNull(body.get("youngGcCount"));
        assertNotNull(body.get("oldGcCount"));
        assertNotNull(body.get("totalGcCount"));
        assertNotNull(body.get("jvmVendor"));
        assertNotNull(body.get("gcStrategy"));
        assertNotNull(body.get("isGenerational"));
        assertNotNull(body.get("directUsedBytes"));
        assertNotNull(body.get("osName"));
        assertNotNull(body.get("osArch"));
        String javaVersion = String.valueOf(body.get("javaVersion"));
        assertEquals(3, javaVersion.split("\n", -1).length, "Java 版本应为三行文本");
    }

    @Test
    void queriesAndStatsEndpointsReturnJson() throws Exception {
        assertEquals(200, get("/api/queries?limit=5").statusCode());
        assertEquals(200, get("/api/stats?topN=3").statusCode());
    }

    @Test
    void queryListSupportsKeywordStatusAndReasonFilters() throws Exception {
        queryLog.append(new QueryLogEntry(1_700_000_000_001L, "10.0.0.1", "example.com.", "A",
                "NOERROR", false, true, "", 3, "", "UDP", "A 93.184.216.34", ""));
        queryLog.append(new QueryLogEntry(1_700_000_000_002L, "10.0.0.2", "ads.tracker.com.", "A",
                "FILTERED", true, false, "", 0, "||ads.tracker.com^", "TCP", "", ""));

        Map<?, ?> byKeyword = json(get("/api/queries?q=example"));
        assertEquals(1, ((Number) byKeyword.get("count")).intValue());

        Map<?, ?> byStatus = json(get("/api/queries?status=BLOCKED"));
        assertEquals(1, ((Number) byStatus.get("count")).intValue());
        Map<?, ?> blockedItem = firstItem(byStatus);
        assertEquals("BLOCKED", blockedItem.get("status"));
        assertEquals("TCP", blockedItem.get("protocol"));

        Map<?, ?> byReason = json(get("/api/queries?reason=缓存"));
        assertEquals(1, ((Number) byReason.get("count")).intValue());
        Map<?, ?> cachedItem = firstItem(byReason);
        assertEquals("缓存命中", cachedItem.get("reason"));
        assertEquals("UDP", cachedItem.get("protocol"));
    }

    @Test
    void queryDetailReturnsSingleEntryOr404() throws Exception {
        queryLog.append(new QueryLogEntry(1_700_000_000_003L, "10.0.0.3", "detail.example.", "AAAA",
                "NOERROR", false, false, "223.5.5.5:53", 12, "", "DOT", "AAAA 2606:4700::1", ""));

        HttpResponse<String> ok = get("/api/queries/detail?id=1700000000003");
        assertEquals(200, ok.statusCode());
        Map<?, ?> body = json(ok);
        assertEquals("detail.example.", body.get("qname"));
        assertEquals("DOT", body.get("protocol"));
        assertEquals("PROCESSED", body.get("status"));
        assertEquals("AAAA 2606:4700::1", body.get("answers"));

        assertEquals(404, get("/api/queries/detail?id=999").statusCode());
        assertEquals(400, get("/api/queries/detail").statusCode());
    }

    private Map<?, ?> json(HttpResponse<String> response) throws Exception {
        return JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
    }

    private static Map<?, ?> firstItem(Map<?, ?> listResponse) {
        @SuppressWarnings("unchecked")
        List<Map<?, ?>> items = (List<Map<?, ?>>) listResponse.get("items");
        assertFalse(items.isEmpty(), "过滤结果不应为空");
        return items.get(0);
    }

    @Test
    void metricsAndPluginsEndpointsReturnJson() throws Exception {
        HttpResponse<String> metricsResponse = get("/api/metrics");
        assertEquals(200, metricsResponse.statusCode());
        HttpResponse<String> plugins = get("/api/plugins");
        assertEquals(200, plugins.statusCode());
        Map<?, ?> pluginsBody = JsonSupport.read(
                new ByteArrayInputStream(plugins.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertTrue(pluginsBody.containsKey("plugins"));
    }

    @Test
    void metricsAggregatesUpstreamStatsByServer() throws Exception {
        metrics.incrementCounter("dns.upstream.queries", "223.5.5.5:53");
        metrics.incrementCounter("dns.upstream.queries", "223.5.5.5:53");
        metrics.incrementCounter("dns.upstream.queries", "8.8.8.8:53");
        metrics.incrementCounter("dns.upstream.failures", "223.5.5.5:53");
        metrics.recordLatency("dns.upstream.latency", 10, "223.5.5.5:53");
        metrics.recordLatency("dns.upstream.latency", 30, "223.5.5.5:53");
        metrics.recordLatency("dns.upstream.latency", 50, "8.8.8.8:53");

        Map<?, ?> body = json(get("/api/metrics"));
        List<?> upstreams = (List<?>) body.get("upstreams");
        assertEquals(2, upstreams.size());
        Map<?, ?> primary = (Map<?, ?>) upstreams.get(0);
        assertEquals("223.5.5.5:53", primary.get("server"));
        assertEquals(2, ((Number) primary.get("queries")).intValue());
        assertEquals(1, ((Number) primary.get("failures")).intValue());
        assertEquals(20.0, ((Number) primary.get("avgLatencyMs")).doubleValue(), 0.001);
        Map<?, ?> secondary = (Map<?, ?>) upstreams.get(1);
        assertEquals("8.8.8.8:53", secondary.get("server"));
        assertEquals(1, ((Number) secondary.get("queries")).intValue());
        assertEquals(0, ((Number) secondary.get("failures")).intValue());
        assertEquals(50.0, ((Number) secondary.get("avgLatencyMs")).doubleValue(), 0.001);
    }

    /** 没有成功样本的上游必须返回 -1，前端据此显示为空而不是误导性的 0ms。 */
    @Test
    void metricsMarksUpstreamWithoutLatencySamples() throws Exception {
        metrics.incrementCounter("dns.upstream.queries", "223.6.6.6:53");
        metrics.incrementCounter("dns.upstream.queries", "223.6.6.6:53");
        metrics.incrementCounter("dns.upstream.failures", "223.6.6.6:53");
        metrics.incrementCounter("dns.upstream.failures", "223.6.6.6:53");

        Map<?, ?> body = json(get("/api/metrics"));
        List<?> upstreams = (List<?>) body.get("upstreams");
        assertEquals(1, upstreams.size());
        Map<?, ?> only = (Map<?, ?>) upstreams.get(0);
        assertEquals("223.6.6.6:53", only.get("server"));
        assertEquals(2, ((Number) only.get("queries")).intValue());
        assertEquals(2, ((Number) only.get("failures")).intValue());
        assertEquals(-1.0, ((Number) only.get("avgLatencyMs")).doubleValue(), 0.001,
                "无成功样本时必须返回 -1，前端据此显示为空而不是 0ms");
        assertEquals(2L, metrics.getCounterValue("dns.upstream.failures{223.6.6.6:53}"));
    }

    @Test
    void metricsIncludesYiANLinkProtocolShare() throws Exception {
        metrics.incrementCounter("dns.protocol", "YIANLINK");
        metrics.incrementCounter("dns.protocol", "YIANLINK");

        Map<?, ?> body = json(get("/api/metrics"));
        List<?> protocols = (List<?>) body.get("protocols");
        Map<?, ?> link = protocols.stream()
                .map(item -> (Map<?, ?>) item)
                .filter(item -> "YiANLink".equals(item.get("name")))
                .findFirst()
                .orElseThrow(() -> new AssertionError("协议占比缺少 YiANLink: " + protocols));
        assertEquals(2, ((Number) link.get("value")).intValue());
    }

    @Test
    void connectionsEndpointIncludesYiANLinkAndMergedTotal() throws Exception {
        connections.open("TCP");
        connections.open("YIANLINK");

        HttpResponse<String> response = get("/api/connections");
        assertEquals(200, response.statusCode());
        Map<?, ?> body = json(response);
        @SuppressWarnings("unchecked")
        Map<String, Object> active = (Map<String, Object>) body.get("active");
        assertEquals(1, ((Number) active.get("TCP")).intValue());
        assertEquals(1, ((Number) active.get("YIANLINK")).intValue(),
                "active 快照必须包含 YIANLINK 键");
        assertEquals(1, ((Number) body.get("yianLinkConnections")).intValue(),
                "yianLinkConnections 字段必须存在且等于 YiANLink 活跃连接数");
        assertEquals(2, ((Number) body.get("totalActive")).intValue(),
                "totalActive 必须合并 YiANLink 连接数");
    }

    @Test
    void performanceEndpointReturnsSlidingWindowSnapshot() throws Exception {
        for (int i = 0; i < 100; i++) {
            performanceMetrics.recordQuery();
        }
        performanceMetrics.recordFailure(FailureKind.UPSTREAM);
        performanceMetrics.recordFailure(FailureKind.REFUSED);
        performanceMetrics.recordLatency(5_000_000L, false, "1.1.1.1:53");

        HttpResponse<String> response = get("/api/metrics/performance");

        assertEquals(200, response.statusCode());
        Map<?, ?> body = json(response);
        assertEquals(60, ((Number) body.get("latencyWindowSeconds")).intValue());
        assertEquals(3600, ((Number) body.get("peakQpsWindowSeconds")).intValue());
        Map<?, ?> peakQps = (Map<?, ?>) body.get("peakQps");
        assertEquals(100.0 / 60.0, ((Number) peakQps.get("value")).doubleValue(), 0.0001);
        assertEquals(100.0 / 60.0, ((Number) peakQps.get("lifetime")).doubleValue(), 0.0001,
                "peakQps.lifetime = 启动至今峰值（卡片主值），单调不减");
        Map<?, ?> latency = (Map<?, ?>) body.get("latency");
        Map<?, ?> overall = (Map<?, ?>) latency.get("overall");
        assertEquals(1, ((Number) overall.get("samples")).intValue());
        double p50 = ((Number) overall.get("p50Ms")).doubleValue();
        assertTrue(p50 >= 5.0 && p50 <= 10.0,
                "5ms 样本落在 5-10ms 分桶，分位数按桶上界估计应在 [5,10] 内");
        Map<?, ?> failures = (Map<?, ?>) body.get("failures");
        assertEquals(2, ((Number) failures.get("total")).intValue());
        assertEquals(2, ((Number) failures.get("lifetime")).intValue(),
                "failures.lifetime = 启动至今累计（卡片主值），与 dns.query.total 同为单调累加");
        assertEquals(2, ((Number) failures.get("currentHour")).intValue(),
                "当前小时累加值保留（折线小时口径不变）");
        assertEquals(1, ((Number) failures.get("upstreamTimeoutOrServfail")).intValue());
        assertEquals(1, ((Number) failures.get("refused")).intValue());
        assertEquals(0, ((Number) failures.get("nxdomain")).intValue());
        assertEquals(0.02, ((Number) failures.get("rate")).doubleValue(), 0.000001);
        Map<?, ?> series = (Map<?, ?>) body.get("series");
        assertEquals(5, ((Number) series.get("intervalSeconds")).intValue(),
                "实时折线粒度 5 秒");
        List<?> points = (List<?>) series.get("points");
        assertEquals(60, points.size(), "实时折线共 5 分钟 = 60 个点");
        Map<?, ?> lastPoint = (Map<?, ?>) points.get(points.size() - 1);
        assertNotNull(lastPoint.get("qps"), "当前秒有查询，QPS 采样点必须有值");
        assertNotNull(lastPoint.get("p50Ms"), "有延迟样本时分位数必须有值");
    }

    @Test
    void historyEndpointReturnsTwelveHourSeries() throws Exception {
        for (int i = 0; i < 100; i++) {
            performanceMetrics.recordQuery();
        }

        HttpResponse<String> response = get("/api/metrics/history");

        assertEquals(200, response.statusCode());
        Map<?, ?> body = json(response);
        assertEquals(12, ((Number) body.get("windowHours")).intValue());
        assertEquals(30_000, ((Number) body.get("refreshIntervalMs")).intValue());
        Map<?, ?> qps = (Map<?, ?>) body.get("qps");
        List<?> qpsValues = (List<?>) qps.get("values");
        assertEquals(43_200, qpsValues.size(), "QPS 曲线必须是最近 12 小时的秒级序列");
        long qpsSum = qpsValues.stream().mapToLong(v -> ((Number) v).longValue()).sum();
        assertEquals(100, qpsSum);
        Map<?, ?> queries = (Map<?, ?>) body.get("queries");
        assertEquals(3_600, ((Number) queries.get("intervalSeconds")).intValue(),
                "查询量为小时级序列");
        assertEquals(12, ((List<?>) queries.get("points")).size(),
                "查询量折线 12 个小时点");
        Map<?, ?> blocked = (Map<?, ?>) body.get("blocked");
        assertEquals(12, ((List<?>) blocked.get("points")).size(),
                "拦截量折线 12 个小时点");
        Map<?, ?> cache = (Map<?, ?>) body.get("cacheHitRate");
        assertEquals(3_600, ((Number) cache.get("intervalSeconds")).intValue(),
                "缓存命中率与其余非实时指标一致按小时聚合");
        assertEquals(12, ((List<?>) cache.get("points")).size(),
                "缓存命中率按小时聚合，12 小时应为 12 个点");
        Map<?, ?> failures = (Map<?, ?>) body.get("failures");
        assertEquals(12, ((List<?>) failures.get("points")).size(),
                "解析失败折线 12 个小时点（单小时指标，非累计和）");
        Map<?, ?> peakQps = (Map<?, ?>) body.get("peakQps");
        assertEquals(12, ((List<?>) peakQps.get("points")).size(),
                "峰值 QPS 折线 12 个小时点");
    }

    @Test
    void connectionsEndpointReturnsEmptySnapshotWithoutTracker() throws Exception {
        HttpResponse<String> response = get("/api/connections");
        assertEquals(200, response.statusCode());
        Map<?, ?> body = json(response);
        assertNotNull(body.get("active"));
        assertEquals(0, ((Number) body.get("totalActive")).intValue());
        assertEquals(0, ((Number) body.get("yianLinkConnections")).intValue());
    }

    @Test
    void maintenanceEndpointsClearQueryLogAndStats() throws Exception {
        queryLog.append(new QueryLogEntry(1_700_000_000_010L, "10.0.0.9", "clear.example.", "A",
                "NOERROR", false, false, "", 1, "", "UDP", "", ""));
        metrics.incrementCounter("dns.query.total");
        performanceMetrics.recordQuery();
        performanceMetrics.recordFailure(FailureKind.UPSTREAM);
        performanceMetrics.recordLatency(5_000_000L, false, "1.1.1.1:53");
        performanceMetrics.recordBlocked();
        performanceMetrics.recordCacheAccess(false, true);

        assertEquals(200, send("POST", "/api/maintenance/clear-query-log", "").statusCode());
        assertTrue(queryLog.recentEntries(10).isEmpty());

        assertEquals(200, send("POST", "/api/maintenance/clear-stats", "").statusCode());
        assertEquals(0, queryLog.statistics(10).allTimeTotal());
        assertEquals(0, metrics.getCounterValue("dns.query.total"));

        var perf = performanceMetrics.snapshot();
        assertEquals(0, perf.totalQueriesInWindow(), "清除统计数据必须清零首页 60 秒查询窗口");
        assertEquals(0.0, perf.peakQps(), 0.0001, "清除统计数据必须清零窗口峰值 QPS");
        assertEquals(0.0, perf.lifetimePeakQps(), 0.0001, "清除统计数据必须清零启动至今峰值");
        assertEquals(0, perf.failures().total(), "清除统计数据必须清零失败窗口");
        assertEquals(0, perf.lifetimeFailures(), "清除统计数据必须清零失败累计");
        assertEquals(0, perf.latency().overall().samples(), "清除统计数据必须清零延迟直方图");

        var history = performanceMetrics.snapshotHistory();
        assertEquals(0, history.queries().get(11).count(), "清除统计数据必须清零小时查询折线");
        assertEquals(0, history.blocked().get(11).count(), "清除统计数据必须清零小时拦截折线");
        assertEquals(0, history.failures().get(11).count(), "清除统计数据必须清零小时失败折线");
        assertEquals(0, history.cacheHitRate().points().get(11).hits(), "清除统计数据必须清零缓存命中");
        assertEquals(0, history.cacheHitRate().points().get(11).misses(), "清除统计数据必须清零缓存未命中");
    }

    @Test
    void configExposesNewHotUpdateFields() throws Exception {
        Map<?, ?> cfg = json(get("/api/config"));
        assertTrue(((Map<?, ?>) cfg.get("server")).containsKey("udpEnabled"));
        assertTrue(((Map<?, ?>) cfg.get("cache")).containsKey("maxTtlSeconds"));
        assertTrue(((Map<?, ?>) cfg.get("logging")).containsKey("statsRetentionHours"));
    }

    @Test
    void configGetReturnsTreeAndPutAppliesValidPatchAtomically() throws Exception {
        HttpResponse<String> before = get("/api/config");
        assertEquals(200, before.statusCode());

        HttpResponse<String> applied = send("PUT", "/api/config", "{\"cache\":{\"maxEntries\":2048}}");
        assertEquals(200, applied.statusCode());
        Map<?, ?> appliedBody = JsonSupport.read(
                new ByteArrayInputStream(applied.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals(Boolean.TRUE, appliedBody.get("applied"));
        @SuppressWarnings("unchecked")
        Map<String, Object> config = (Map<String, Object>) appliedBody.get("config");
        @SuppressWarnings("unchecked")
        Map<String, Object> cache = (Map<String, Object>) config.get("cache");
        assertEquals(2048, cache.get("maxEntries"));
    }

    @Test
    void invalidConfigPatchIsRejectedAndCurrentConfigUnchanged() throws Exception {
        Map<String, Object> before = JsonSupport.read(
                new ByteArrayInputStream(get("/api/config").body().getBytes(StandardCharsets.UTF_8)), Map.class);
        @SuppressWarnings("unchecked")
        int originalUdpPort = ((Number) ((Map<String, Object>) before.get("server"))
                .get("udpPort")).intValue();

        HttpResponse<String> rejected = send("PUT", "/api/config", "{\"server\":{\"udpPort\":99999}}");
        assertEquals(400, rejected.statusCode());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(rejected.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals(Boolean.FALSE, body.get("applied"));
        assertFalse(((List<?>) body.get("errors")).isEmpty(), "非法 patch 应携带字段级错误");

        Map<String, Object> after = JsonSupport.read(
                new ByteArrayInputStream(get("/api/config").body().getBytes(StandardCharsets.UTF_8)), Map.class);
        @SuppressWarnings("unchecked")
        int currentUdpPort = ((Number) ((Map<String, Object>) after.get("server"))
                .get("udpPort")).intValue();
        assertEquals(originalUdpPort, currentUdpPort, "校验失败后配置应保持不变");
    }

    @Test
    void addRulePersistsAndReportsCounts() throws Exception {
        HttpResponse<String> response = send("POST", "/api/rules",
                "{\"content\":\"||example-ads.test^\",\"group\":\"blocklist\"}");
        assertEquals(200, response.statusCode());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(response.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals(Boolean.TRUE, body.get("accepted"));
        assertEquals(1, body.get("addedRules"));
        assertEquals(1, server.ruleService().blockRules().size());
    }

    @Test
    void addRuleWithBlankContentReturns400() throws Exception {
        HttpResponse<String> response = send("POST", "/api/rules",
                "{\"content\":\"\",\"group\":\"blocklist\"}");
        assertEquals(400, response.statusCode());
    }

    @Test
    void addRewriteRuleAndReplaceGroupThroughApi() throws Exception {
        HttpResponse<String> add = send("POST", "/api/rules",
                "{\"content\":\"alias.example.com 1.2.3.4\",\"group\":\"rewrite\"}");
        assertEquals(200, add.statusCode());
        assertEquals(1, server.ruleService().rewriteRules().size());

        HttpResponse<String> replace = send("PUT", "/api/rules",
                "{\"content\":\"one.example.com\\ntwo.example.com\",\"group\":\"blocklist\"}");
        assertEquals(200, replace.statusCode());
        assertEquals(2, server.ruleService().blockRules().size());
    }

    @Test
    void wildcardRewriteCrossDomainAcceptedSameDomainRejectedThroughApi() throws Exception {
        HttpResponse<String> ok = send("POST", "/api/rules",
                "{\"content\":\"*.ex.com web.ex1.com\",\"group\":\"rewrite\"}");
        assertEquals(200, ok.statusCode(), ok.body());
        assertEquals(1, server.ruleService().rewriteRules().size());

        HttpResponse<String> same = send("POST", "/api/rules",
                "{\"content\":\"*.ex.com web.ex.com\",\"group\":\"rewrite\"}");
        assertEquals(400, same.statusCode(), same.body());
        assertTrue(same.body().contains("通配符源的目标不能指向同域或其子域"), same.body());

        HttpResponse<String> replace = send("PUT", "/api/rules",
                "{\"content\":\"*.EX.COM. A.B.EX.COM.\",\"group\":\"rewrite\"}");
        assertEquals(400, replace.statusCode(), replace.body());
        assertEquals(1, server.ruleService().rewriteRules().size());
    }

    @Test
    void remoteRuleSourceCanBeAddedListedAndRemovedThroughApi() throws Exception {
        HttpResponse<String> add = send("POST", "/api/rules/sources",
                "{\"url\":\"http://127.0.0.1:1/rules.txt\",\"group\":\"blocklist\","
                        + "\"intervalSeconds\":60,\"enabled\":true}");
        assertEquals(200, add.statusCode());
        Map<?, ?> added = JsonSupport.read(
                new ByteArrayInputStream(add.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        String id = String.valueOf(added.get("id"));
        assertNotNull(id);

        HttpResponse<String> list = get("/api/rules/sources");
        assertEquals(200, list.statusCode());
        Map<?, ?> listBody = JsonSupport.read(
                new ByteArrayInputStream(list.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals(1, ((List<?>) listBody.get("sources")).size());

        HttpResponse<String> removed = send("DELETE", "/api/rules/sources?id=" + id, null);
        assertEquals(200, removed.statusCode());
        assertEquals(0, server.ruleService().sources().size());
    }

    @Test
    void ruleListAndGroupSourcesApiWork() throws Exception {
        HttpResponse<String> saveRules = send("PUT", "/api/rules",
                "{\"content\":\"||api-block.example^\",\"group\":\"blocklist\"}");
        assertEquals(200, saveRules.statusCode());

        HttpResponse<String> saveSources = send("PUT", "/api/rules/sources",
                "{\"group\":\"blocklist\",\"sources\":[{\"name\":\"API列表\","
                        + "\"url\":\"http://127.0.0.1:1/api.txt\"}],"
                        + "\"intervalSeconds\":3600,\"enabled\":true}");
        assertEquals(200, saveSources.statusCode());

        HttpResponse<String> list = get("/api/rules?group=blocklist");
        assertEquals(200, list.statusCode());
        Map<?, ?> body = JsonSupport.read(
                new ByteArrayInputStream(list.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertTrue(String.valueOf(body.get("content")).contains("api-block.example"));
        assertEquals(1, ((List<?>) body.get("sources")).size());
        Map<?, ?> source = (Map<?, ?>) ((List<?>) body.get("sources")).get(0);
        assertEquals("API列表", source.get("name"));

        HttpResponse<String> refresh = send("POST",
                "/api/rules/sources/refresh?group=blocklist", null);
        assertEquals(200, refresh.statusCode());
        assertTrue(refresh.body().contains("已触发"));
    }

    @Test
    void systemRestartAndShutdownAreAccepted() throws Exception {
        HttpResponse<String> restart = send("POST", "/api/system/restart", null);
        assertEquals(202, restart.statusCode());
        assertTrue(restart.body().contains("重启"));
        // 202 先返回、handler 紧随其后执行，客户端立即断言存在竞态，轮询等待
        awaitCount(restartCalls);
        assertEquals(1, restartCalls.get());

        HttpResponse<String> shutdown = send("POST", "/api/system/shutdown", null);
        assertEquals(202, shutdown.statusCode());
        assertTrue(shutdown.body().contains("关闭"));
        awaitCount(shutdownCalls);
        assertEquals(1, shutdownCalls.get());
    }

    /** SystemController 先响应 202 再执行 handler，轮询等待计数到达，避免时序竞态。 */
    private static void awaitCount(AtomicInteger counter) throws InterruptedException {
        for (int i = 0; i < 100 && counter.get() == 0; i++) {
            Thread.sleep(10);
        }
    }

    @Test
    void meReturnsUsernameAndLogoutInvalidatesToken() throws Exception {
        HttpResponse<String> me = get("/api/auth/me");
        assertEquals(200, me.statusCode());
        Map<?, ?> meBody = JsonSupport.read(
                new ByteArrayInputStream(me.body().getBytes(StandardCharsets.UTF_8)), Map.class);
        assertEquals("admin", meBody.get("username"));

        HttpResponse<String> logout = send("POST", "/api/auth/logout", null);
        assertEquals(200, logout.statusCode());

        HttpResponse<String> afterLogout = get("/api/auth/me");
        assertEquals(401, afterLogout.statusCode());
    }

    @Test
    void dashboardServesHtml() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/"))
                .GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue("Content-Type").orElse("").startsWith("text/html"));
        assertTrue(response.body().contains("<!DOCTYPE html>"));
    }

    @Test
    void bundledAssetsServedWithoutAuth() throws Exception {
        Path assetsDir = Path.of("src", "main", "resources", "static", "assets");
        String fileName;
        try (var stream = java.nio.file.Files.list(assetsDir)) {
            fileName = stream.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith(".js"))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("static/assets 下应有构建产物 js"));
        }
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/assets/" + fileName))
                .GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue("Content-Type").orElse("")
                .startsWith("application/javascript"));
        assertFalse(response.body().isEmpty());
    }

    @Test
    void unknownOrUnsafeAssetPathsReturn404() throws Exception {
        HttpRequest missing = HttpRequest.newBuilder(URI.create(baseUrl + "/assets/no-such.js"))
                .GET().build();
        assertEquals(404, client.send(missing, HttpResponse.BodyHandlers.ofString()).statusCode());

        HttpRequest traversal = HttpRequest.newBuilder(URI.create(baseUrl + "/assets/../index.html"))
                .GET().build();
        assertEquals(404, client.send(traversal, HttpResponse.BodyHandlers.ofString()).statusCode());
    }
}