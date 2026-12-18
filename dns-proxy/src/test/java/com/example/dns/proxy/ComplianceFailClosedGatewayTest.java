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

package com.example.dns.proxy;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-H1 合规 fail-closed（网关装配层开关切换验证，端到端）：
 * <ol>
 *   <li>{@code level2Enabled=true} + SQLite 打不开 → DNS 正常服务、管理面拒绝启动
 *       （webAdmin=null、端口拒绝连接、[FATAL] 打印）；</li>
 *   <li>{@code level2Enabled=false} + SQLite 打不开 → 完全回归历史降级：
 *       [WARN] 降级日志、管理面照常启动、旧单账号登录可用、无任何 [FATAL] 残留；</li>
 *   <li>{@code level2Enabled=true} + 全部组件可用 → 正常启动、管理面可达。</li>
 * </ol>
 * 本测试只覆盖启动装配层与管理面，不触碰 DnsHandlerPipeline 查询逻辑。
 */
class ComplianceFailClosedGatewayTest {

    @TempDir
    Path tempDir;

    private DnsGatewayApplication app;
    private PrintStream originalErr;
    private ByteArrayOutputStream errBuffer;

    @AfterEach
    void tearDown() {
        if (originalErr != null) {
            System.setErr(originalErr);
            originalErr = null;
        }
        if (app != null) {
            app.close();
            app = null;
        }
    }

    /**
     * 写网关配置。{@code sqliteBroken=true} 时把 {@code yiandns.db} 预建为目录——
     * SQLite 打开目录必然失败，复现"SQLite 持久化未启用"的真实降级路径。
     */
    private Path writeConfig(int udpPort, int tcpPort, int webPort, boolean level2,
                             boolean sqliteBroken) throws IOException {
        Path dataDir = tempDir.resolve("data-" + System.nanoTime());
        Files.createDirectories(dataDir);
        if (sqliteBroken) {
            Files.createDirectory(dataDir.resolve("yiandns.db"));
        }
        Path configFile = tempDir.resolve("config-" + System.nanoTime() + ".yaml");
        // 注意：YAML 重复键会互相覆盖——tls 必须并入唯一 web 块，compliance 单独成块
        String tlsBlock = level2 ? "  tls:\n    terminatedByProxy: true\n" : "";
        String complianceBlock = level2 ? "compliance:\n  level2Enabled: true\n" : "";
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: %d
                upstreams:
                  - address: 127.0.0.1:1
                    protocol: UDP
                cache:
                  enabled: false
                storage:
                  dataDir: %s
                logging:
                  queryLogEnabled: true
                web:
                  enabled: true
                  bindAddress: 127.0.0.1
                  port: %d
                  adminUsername: admin
                  adminPassword: admin
                %s%s""".formatted(udpPort, tcpPort, dataDir, webPort, tlsBlock,
                complianceBlock),
                StandardCharsets.UTF_8);
        return configFile;
    }

    private DnsGatewayApplication buildApp(Path configFile) {
        return DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .exitOnShutdown(false)
                .build();
    }

    private static int pickFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    private void captureErr() {
        originalErr = System.err;
        errBuffer = new ByteArrayOutputStream(8192);
        System.setErr(new PrintStream(errBuffer, true, StandardCharsets.UTF_8));
    }

    private String capturedErr() {
        return errBuffer == null ? "" : errBuffer.toString(StandardCharsets.UTF_8);
    }

    private String stopCaptureErr() {
        String out = capturedErr();
        if (originalErr != null) {
            System.setErr(originalErr);
            originalErr = null;
        }
        return out;
    }

    /** UDP 查询：返回 rcode；超时返回 -1（-1 = DNS 服务未应答）。 */
    private static int queryUdp(int port, String qname) throws Exception {
        Record question = Record.newRecord(Name.fromConstantString(qname + "."),
                Type.A, DClass.IN);
        Message query = Message.newQuery(question);
        byte[] payload = query.toWire();
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(1_500);
            socket.send(new DatagramPacket(payload, payload.length,
                    new InetSocketAddress("127.0.0.1", port)));
            byte[] buffer = new byte[4096];
            DatagramPacket response = new DatagramPacket(buffer, buffer.length);
            try {
                socket.receive(response);
            } catch (java.net.SocketTimeoutException e) {
                return -1;
            }
            return new Message(java.util.Arrays.copyOf(response.getData(),
                    response.getLength())).getHeader().getRcode();
        }
    }

    @Test
    @DisplayName("合规开 + SQLite 打不开：DNS 正常服务，管理面拒绝启动（[FATAL]）")
    void level2EnabledWithBrokenSqliteRejectsWebAdminButServesDns() throws Exception {
        int udpPort = pickFreePort();
        int webPort = pickFreePort();
        Path configFile = writeConfig(udpPort, pickFreePort(), webPort, true, true);

        captureErr();
        app = buildApp(configFile);
        app.start();
        String err = stopCaptureErr();

        assertTrue(app.isStarted(), "DNS 网关本体必须正常启动（不 fail-stop）");
        assertNull(app.webAdmin(), "合规开启且 SQLite 打不开时管理面必须拒绝启动");
        assertTrue(err.contains("[FATAL] 等保二级合规已开启，管理面拒绝启动"),
                "必须打印 [FATAL] 拒绝启动原因: " + err);
        assertTrue(err.contains("[WARN] SQLite 持久化未启用"),
                "SQLite 降级 WARN 仍须保留（定位线索）: " + err);

        // 管理面端口拒绝连接 = 物理级 fail-closed（无监听 socket）
        HttpClient client = HttpClient.newHttpClient();
        HttpRequest probe = HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + webPort + "/")).GET().build();
        assertThrows(IOException.class, () -> client.send(probe,
                HttpResponse.BodyHandlers.ofString()),
                "管理面拒绝启动后端口必须不可达");

        // DNS 查询服务照常应答（合规开 + allowRecursion 空 → 本地拒绝也必须有响应）
        int rcode = queryUdp(udpPort, "example.test");
        assertTrue(rcode >= 0, "拒绝管理面启动不得影响 DNS 查询应答，实际 rcode=" + rcode);
    }

    @Test
    @DisplayName("合规关 + SQLite 打不开：完全回归历史降级（管理面启动 + 单账号登录）")
    void legacyModeWithBrokenSqliteKeepsGracefulDegradation() throws Exception {
        int udpPort = pickFreePort();
        int webPort = pickFreePort();
        Path configFile = writeConfig(udpPort, pickFreePort(), webPort, false, true);

        captureErr();
        app = buildApp(configFile);
        app.start();
        String err = stopCaptureErr();

        assertTrue(app.isStarted());
        assertNotNull(app.webAdmin(), "合规关闭时管理面必须照常启动（历史降级契约）");
        assertTrue(err.contains("[WARN] SQLite 持久化未启用"),
                "历史 WARN 降级日志必须保留: " + err);
        assertFalse(err.contains("[FATAL]"),
                "合规关闭不得残留本轮新增 fail-closed 逻辑: " + err);
        assertFalse(err.contains("管理面拒绝启动"),
                "合规关闭不得出现拒绝启动字样: " + err);
        assertFalse(err.contains("缺失组件"),
                "合规关闭不得出现组件缺失检查输出: " + err);

        HttpClient client = HttpClient.newHttpClient();
        HttpRequest login = HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + webPort + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"username\":\"admin\",\"password\":\"admin\"}",
                        StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = client.send(login, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(),
                "合规关闭 + SQLite 缺失时旧单账号登录必须可用: " + response.body());
        assertTrue(response.body().contains("token"));
    }

    @Test
    @DisplayName("合规开 + 全部组件可用：正常启动且管理面可达")
    void level2EnabledWithHealthySqliteStartsNormally() throws Exception {
        int udpPort = pickFreePort();
        int webPort = pickFreePort();
        Path configFile = writeConfig(udpPort, pickFreePort(), webPort, true, false);

        captureErr();
        app = buildApp(configFile);
        app.start();
        String err = stopCaptureErr();

        assertTrue(app.isStarted());
        assertNotNull(app.webAdmin(), "组件齐全时管理面必须正常启动");
        assertFalse(err.contains("[FATAL]"), "组件齐全时不得出现 [FATAL]: " + err);
        assertEquals(webPort, app.webAdmin().port(),
                "管理面必须绑定配置端口（防 YAML 键覆盖回归）");

        HttpClient client = HttpClient.newHttpClient();
        HttpRequest dashboard = HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + webPort + "/"))
                .header("X-Forwarded-Proto", "https")
                .GET().build();
        HttpResponse<String> response = client.send(dashboard,
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(),
                "合规开启（反代 TLS 模式）时管理面必须可达: " + response.body());
    }
}