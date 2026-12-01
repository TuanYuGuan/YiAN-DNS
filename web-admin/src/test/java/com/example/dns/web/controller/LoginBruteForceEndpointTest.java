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

import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.AuditLogService;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.auth.LoginRateLimiter;
import com.example.dns.web.auth.SecurityAuditFilter;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpServer;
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
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 登录频控拦截端到端测试（防暴力破解，等保 2.0 合规修复回归）：实跑 JDK HttpServer
 * + SQLite 临时库，验证 MiMO 红队 P0 缺陷「登录失败无阻断」的修复：
 * <ol>
 *   <li>同一 IP 连续 5 次错误密码均返回 401（LOGIN_FAILED 正常留痕）；</li>
 *   <li>第 6 次请求直接返回 {@code 429 Too Many Requests}，响应头携带
 *       {@code Retry-After: 60}，响应体错误码 {@code TOO_MANY_ATTEMPTS}；</li>
 *   <li>被拦截后即使携带正确密码也返回 429（拦截先于凭据校验）；</li>
 *   <li>触发拦截时写入 {@code BRUTE_FORCE_BLOCKED} 审计日志（等保联动）。</li>
 * </ol>
 * 注：本测试显式关闭内网豁免（e2e 客户端来自 127.0.0.1，关闭豁免才能端到端
 * 复现攻击者路径）；生产装配默认回环豁免、内网放宽，见 LoginRateLimiterTest。
 */
class LoginBruteForceEndpointTest {

    @TempDir
    Path tempDir;

    private HttpServer server;
    private SqlitePersistenceService persistence;
    private AuditLogService auditLog;
    private LoginRateLimiter limiter;
    private HttpClient client;
    private String baseUrl;

    @BeforeEach
    void setUp() throws Exception {
        AuthService auth = new AuthService("admin", "admin-pw");
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .open();
        auditLog = persistence.auditLog();
        SecurityAuditFilter filter = new SecurityAuditFilter(auditLog, auth);
        limiter = new LoginRateLimiter(5, 60_000L, false);
        AuthController controller = new AuthController(auth, auditLog, filter, limiter);
        HttpRouter router = new HttpRouter(auth, false, filter);
        controller.register(router);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", router::dispatch);
        server.setExecutor(java.util.concurrent.Executors.newThreadPerTaskExecutor(
                Thread.ofVirtual().name("brute-e2e-", 0).factory()));
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        client = HttpClient.newHttpClient();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
        if (persistence != null) {
            persistence.close();
        }
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("6 次登录：前 5 次 401，第 6 次 429 + Retry-After + BRUTE_FORCE_BLOCKED 审计")
    void sixthLoginAttemptIsBlockedWith429AndAudited() throws Exception {
        for (int i = 0; i < 5; i++) {
            HttpResponse<String> response = postLogin("admin", "wrong-" + i);
            assertEquals(401, response.statusCode(),
                    "前 5 次错误密码必须正常返回 401（第 " + (i + 1) + " 次）");
        }


        HttpResponse<String> blocked = postLogin("admin", "wrong-5");
        assertEquals(429, blocked.statusCode(), "第 6 次请求必须被频控拦截返回 429");
        assertEquals("60", blocked.headers().firstValue("Retry-After").orElse(""),
                "429 响应必须携带 Retry-After: 60 头");
        assertTrue(blocked.body().contains("TOO_MANY_ATTEMPTS"),
                "429 响应体必须含 TOO_MANY_ATTEMPTS 错误码，实际: " + blocked.body());

        assertEquals(429, postLogin("admin", "admin-pw").statusCode(),
                "被拦截后即使携带正确密码也必须 429（拦截先于凭据校验）");

        assertTrue(awaitBruteForceBlockedAudit(10_000L),
                "429 拦截必须写 BRUTE_FORCE_BLOCKED 审计日志（等保联动）");
    }

    /** 轮询等待 BRUTE_FORCE_BLOCKED 审计落库（VIP 队列异步刷盘）。 */
    private boolean awaitBruteForceBlockedAudit(long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            List<AuditLogRecord> recent = auditLog.recent(100);
            if (recent.stream().anyMatch(r ->
                    "BRUTE_FORCE_BLOCKED".equals(r.action()) && "admin".equals(r.username()))) {
                return true;
            }
            Thread.sleep(100);
        }
        return false;
    }

    private HttpResponse<String> postLogin(String username, String password) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JsonSupport.write(Map.of("username", username, "password", password)),
                        StandardCharsets.UTF_8))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }
}