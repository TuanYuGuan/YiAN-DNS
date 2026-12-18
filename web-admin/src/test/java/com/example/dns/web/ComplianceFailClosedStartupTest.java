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

package com.example.dns.web;

import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.auth.CredentialVerifier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-H1 合规 fail-closed（启动装配层负例）：
 * <ol>
 *   <li>{@code level2Enabled=true} + SQLite 不可用 → 拒绝管理面启动，
 *       [FATAL] 点名三组件、消息脱敏（不含数据目录路径）；</li>
 *   <li>{@code level2Enabled=true} + SQLite 可用但用户表损坏（userService 缺失）
 *       → 独立命中"多用户体系"缺失并拒绝启动；</li>
 *   <li>{@code level2Enabled=false} + SQLite 不可用 → 完全回归历史降级：
 *       管理面照常启动、旧单账号登录可用、仅 WARN 无 fail-closed 残留。</li>
 * </ol>
 * 拒绝启动发生在任何监听资源创建之前：固定端口在异常后必须可被重新绑定（无 socket 泄漏）。
 */
class ComplianceFailClosedStartupTest {

    @TempDir
    Path tempDir;

    private WebAdminServer server;
    private SqlitePersistenceService persistence;
    private PrintStream originalErr;
    private ByteArrayOutputStream errBuffer;

    @AfterEach
    void tearDown() {
        if (originalErr != null) {
            System.setErr(originalErr);
            originalErr = null;
        }
        if (server != null) {
            try {
                server.stop();
            } catch (RuntimeException ignored) {
                // 未启动成功时 stop 不应成为失败原因
            }
            server = null;
        }
        if (persistence != null) {
            persistence.close();
            persistence = null;
        }
    }

    /** 合规开启配置：TLS 反代终结 + 访问日志开启（满足 ConfigValidator 合规校验）。 */
    private DnsConfigManager compliantConfigManager() throws Exception {
        return configManager("""
                compliance:
                  level2Enabled: true
                web:
                  bindAddress: 127.0.0.1

                  adminUsername: admin
                  adminPassword: admin
                  tls:
                    terminatedByProxy: true
                logging:
                  queryLogEnabled: true
                """);
    }

    /** 合规关闭配置（历史默认，不写 compliance 段）。 */
    private DnsConfigManager legacyConfigManager() throws Exception {
        return configManager("""
                web:
                  bindAddress: 127.0.0.1

                  adminUsername: admin
                  adminPassword: admin
                logging:
                  queryLogEnabled: true
                """);
    }

    private DnsConfigManager configManager(String yaml) throws Exception {
        Path cfg = tempDir.resolve("config-" + System.nanoTime() + ".yaml");
        Files.writeString(cfg, yaml, StandardCharsets.UTF_8);
        DnsConfigManager manager = DnsConfigManager.fromFiles(cfg);
        manager.load();
        return manager;
    }

    private WebAdminServer.Builder builder(DnsConfigManager manager, int port)
            throws IOException {
        return WebAdminServer.builder(new InetSocketAddress("127.0.0.1", port))
                .configManager(manager)
                .metrics(new InMemoryMetricsRegistry())
                .performanceMetrics(new PerformanceMetrics())
                .queryLog(QueryLogService.inMemory(100))
                .plugins(List.of())
                .ruleService(new RuleService(tempDir.resolve("user-rules.tsv")))
                .connectionTracker(new ConnectionsTracker());
    }

    private static int pickFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    /** 捕获 start() 期间的 System.err（[FATAL]/[WARN] 断言用）。 */
    private void captureErr() {
        originalErr = System.err;
        errBuffer = new ByteArrayOutputStream(4096);
        System.setErr(new PrintStream(errBuffer, true, StandardCharsets.UTF_8));
    }

    private String capturedErr() {
        return errBuffer == null ? "" : errBuffer.toString(StandardCharsets.UTF_8);
    }

    /** 断言拒绝启动后端口未被占用（可重新绑定 = 无 socket 泄漏）。 */
    private static void assertPortFree(int port) throws IOException {
        try (ServerSocket probe = new ServerSocket(port)) {
            assertTrue(probe.isBound(), "拒绝启动后端口必须可重新绑定: " + port);
        }
    }

    @Test
    @DisplayName("合规开 + SQLite 不可用：拒绝管理面启动，[FATAL] 点名三组件且消息脱敏")
    void level2EnabledWithSqliteMissingRejectsStartup() throws Exception {
        int port = pickFreePort();
        captureErr();
        server = builder(compliantConfigManager(), port)
                .sqlitePersistence(null)
                .build();

        WebAdminServer.ComplianceComponentsMissingException e =
                assertThrows(WebAdminServer.ComplianceComponentsMissingException.class,
                        server::start, "合规开启且组件缺失必须拒绝管理面启动");
        System.setErr(originalErr);
        originalErr = null;

        String message = e.getMessage();
        assertTrue(message.contains("SQLite 持久化"), "缺失组件须点名 SQLite: " + message);
        assertTrue(message.contains("审计服务"), "缺失组件须点名审计服务: " + message);
        assertTrue(message.contains("多用户体系"), "缺失组件须点名多用户体系: " + message);
        assertFalse(message.contains(tempDir.toString()),
                "错误信息不得回显数据目录路径（脱敏）: " + message);
        assertFalse(message.contains("jdbc:"), "错误信息不得回显连接串: " + message);

        String err = capturedErr();
        assertTrue(err.contains("[FATAL] 等保二级合规已开启，管理面拒绝启动"),
                "[FATAL] 必须打印拒绝启动原因: " + err);
        assertTrue(err.contains("修复方向"), "[FATAL] 必须给出修复方向: " + err);
        assertFalse(err.contains(tempDir.toString()), "[FATAL] 输出不得回显数据目录路径");
        assertPortFree(port);
    }

    @Test
    @DisplayName("合规开 + SQLite 可用但用户表损坏：独立命中 userService 缺失并拒绝启动")
    void level2EnabledWithUserStoreBrokenRejectsStartup() throws Exception {
        int port = pickFreePort();
        Path dbFile = tempDir.resolve("broken-users.db");
        persistence = SqlitePersistenceService.builder()
                .dbFile(dbFile)
                .cleanupOnStartup(false)
                .open();
        // 破坏用户表：ensureDefaultAdmin 必抛 SQLException → initMultiUser 返回 null
        try (java.sql.Connection conn =
                     DriverManager.getConnection("jdbc:sqlite:" + dbFile);
             Statement stmt = conn.createStatement()) {
            stmt.execute("DROP TABLE IF EXISTS sys_users");
        }

        captureErr();
        server = builder(compliantConfigManager(), port)
                .sqlitePersistence(persistence)
                .build();

        WebAdminServer.ComplianceComponentsMissingException e =
                assertThrows(WebAdminServer.ComplianceComponentsMissingException.class,
                        server::start,
                        "userService 缺失（SQLite/审计可用）时同样必须拒绝启动");
        System.setErr(originalErr);
        originalErr = null;

        String message = e.getMessage();
        assertTrue(message.contains("多用户体系"),
                "独立检查须点名多用户体系缺失: " + message);
        assertFalse(message.contains("SQLite 持久化（sqlitePersistence）"),
                "SQLite 可用时不得误报缺失: " + message);
        assertFalse(message.contains("审计服务（auditLog）"),
                "审计可用时不得误报缺失: " + message);

        String err = capturedErr();
        assertTrue(err.contains("[ERROR] 多用户体系初始化失败"),
                "initMultiUser 失败须输出 [ERROR] 级线索（合规开启分支）: " + err);
        assertTrue(err.contains("[FATAL]"), "最终必须 fail-closed 拒绝启动: " + err);
        assertPortFree(port);
    }

    @Test
    @DisplayName("合规关 + SQLite 不可用：完全回归历史降级（管理面启动 + 单账号登录）")
    void legacyModeKeepsGracefulDegradationWhenSqliteMissing() throws Exception {
        int port = pickFreePort();
        captureErr();
        server = builder(legacyConfigManager(), port)
                .sqlitePersistence(null)
                .build();
        server.start();
        String errWhileRunning = capturedErr();
        System.setErr(originalErr);
        originalErr = null;

        assertTrue(errWhileRunning.contains("[WARN] 管理面当前为明文 HTTP"),
                "合规关闭必须保留历史明文 HTTP 告警（WebAdminServer 层既有契约）: "
                        + errWhileRunning);
        assertFalse(errWhileRunning.contains("[FATAL]"),
                "合规关闭不得残留本轮新增 fail-closed 逻辑: " + errWhileRunning);
        assertFalse(errWhileRunning.contains("拒绝启动"),
                "合规关闭不得出现拒绝启动字样: " + errWhileRunning);
        assertFalse(errWhileRunning.contains("缺失组件"),
                "合规关闭不得出现组件缺失检查输出: " + errWhileRunning);
        assertTrue(server.port() > 0, "合规关闭时管理面照常启动");

        HttpClient client = HttpClient.newHttpClient();
        HttpRequest login = HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + server.port() + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"username\":\"admin\",\"password\":\"admin\"}",
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(login, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(),
                "合规关闭 + SQLite 缺失时旧单账号登录必须可用（历史契约）: " + response.body());
        assertNotNull(response.body());
        assertTrue(response.body().contains("token"), "单账号登录须返回会话 token");
    }

    @Test
    @DisplayName("合规开 + 全部组件可用：正常启动且登录走多用户体系")
    void level2EnabledWithAllComponentsStartsNormally() throws Exception {
        int port = pickFreePort();
        Path dbFile = tempDir.resolve("ok.db");
        persistence = SqlitePersistenceService.builder()
                .dbFile(dbFile)
                .cleanupOnStartup(false)
                .open();
        captureErr();
        server = builder(compliantConfigManager(), port)
                .sqlitePersistence(persistence)
                .build();
        server.start();
        String err = capturedErr();
        System.setErr(originalErr);
        originalErr = null;

        assertFalse(err.contains("[FATAL]"), "组件齐全时不得出现 [FATAL]: " + err);
        assertTrue(server.port() > 0, "组件齐全时管理面正常启动");

        // 合规开时管理面要求 X-Forwarded-Proto: https（terminatedByProxy 模式）
        HttpClient client = HttpClient.newHttpClient();
        HttpRequest login = HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + server.port() + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-Proto", "https")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"username\":\"admin\",\"password\":\"admin\"}",
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(login, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(),
                "组件齐全时登录必须成功（多用户体系）: " + response.body());
        assertTrue(response.body().contains("token"), "登录须返回会话 token");
    }

    /** 顺带确认：AuthService 层运行期守卫——合规开 + 无 verifier 拒绝登录。 */
    @Test
    @DisplayName("AuthService 运行期守卫：合规开且无多用户校验器时拒绝一切登录")
    void authServiceRejectsLoginWhenLevel2WithoutVerifier() {
        AuthService auth = new AuthService("admin", "admin");
        auth.setComplianceProvider(() -> true);
        assertNull(auth.login("admin", "admin"),
                "合规开启且无 CredentialVerifier 必须 fail-closed 拒绝登录");

        AuthService off = new AuthService("admin", "admin");
        off.setComplianceProvider(() -> false);
        assertNotNull(off.login("admin", "admin"),
                "合规关闭时旧单账号登录必须保持历史行为");

        AuthService on = new AuthService("admin", "admin");
        on.setComplianceProvider(() -> true);
        on.useCredentialVerifier((u, p) -> "admin".equals(u) && "admin".equals(p)
                ? new CredentialVerifier.Verified(u, "SUPER_ADMIN", false)
                : null);
        assertNotNull(on.login("admin", "admin"),
                "合规开启且多用户校验器就绪时登录不受影响");
    }
}