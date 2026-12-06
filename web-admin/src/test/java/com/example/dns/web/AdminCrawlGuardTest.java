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
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.http.HttpRouter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 防公网暴露与防搜索引擎抓取加固回归（公网事故：8080 被 Bing 收录）：
 * <ol>
 *   <li>{@code GET /robots.txt} → 200、MIME {@code text/plain}、内容全量 Disallow；</li>
 *   <li>全站响应（首页/静态资源/错误码）强制携带三安全头：
 *       {@code X-Robots-Tag: noindex, nofollow, noarchive}、
 *       {@code X-Frame-Options: DENY}、{@code X-Content-Type-Options: nosniff}；</li>
 *   <li>{@code /assets/} 静态分支不经 Router dispatch，单独注入的路径同样覆盖。</li>
 * </ol>
 */
class AdminCrawlGuardTest {

    private static final String ROBOTS_BODY = "User-agent: *\nDisallow: /\n";

    @TempDir
    Path tempDir;

    private com.example.dns.web.WebAdminServer server;
    private HttpClient client;
    private String baseUrl;

    @BeforeEach
    void setUp() throws Exception {
        DnsConfigManager configManager = DnsConfigManager.fromFiles();
        configManager.load();
        server = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 0))
                .configManager(configManager)
                .metrics(new com.example.dns.metrics.InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .auth(new AuthService("admin", "admin-pw"))
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker())
                .build();
        server.start();
        baseUrl = "http://127.0.0.1:" + server.port();
        client = HttpClient.newHttpClient();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
        }
    }

    private HttpResponse<String> get(String path) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(baseUrl + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static void assertSecurityHeaders(HttpResponse<?> response) {
        assertEquals("noindex, nofollow, noarchive",
                response.headers().firstValue("X-Robots-Tag").orElse(""),
                "X-Robots-Tag 必须为 noindex, nofollow, noarchive");
        assertEquals("DENY",
                response.headers().firstValue("X-Frame-Options").orElse(""),
                "X-Frame-Options 必须为 DENY");
        assertEquals("nosniff",
                response.headers().firstValue("X-Content-Type-Options").orElse(""),
                "X-Content-Type-Options 必须为 nosniff");
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("GET /robots.txt → 200 + text/plain + 全量 Disallow")
    void robotsTxtServedAsPlainTextWithFullDisallow() throws Exception {
        HttpResponse<String> response = get("/robots.txt");
        assertEquals(200, response.statusCode(), "robots.txt 必须可访问");
        String contentType = response.headers().firstValue("Content-Type").orElse("");
        assertTrue(contentType.startsWith("text/plain"),
                "robots.txt MIME 必须是 text/plain，实际: " + contentType);
        assertEquals(ROBOTS_BODY, response.body(),
                "robots.txt 内容必须逐字节为 User-agent:* + Disallow:/");
        assertSecurityHeaders(response);
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("首页与未知 API 响应均携带三安全头（Router 链路注入）")
    void securityHeadersPresentOnRouterResponses() throws Exception {
        HttpResponse<String> dashboard = get("/");
        assertEquals(200, dashboard.statusCode());
        assertSecurityHeaders(dashboard);

        HttpResponse<String> missing = get("/api/no-such-endpoint");
        assertEquals(404, missing.statusCode());
        assertSecurityHeaders(missing);
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("/assets/ 静态分支（不经 dispatch）同样携带三安全头")
    void securityHeadersPresentOnStaticAssetBranch() throws Exception {
        HttpResponse<String> missingAsset = get("/assets/no-such-file.js");
        assertEquals(404, missingAsset.statusCode());
        assertSecurityHeaders(missingAsset);
    }

}