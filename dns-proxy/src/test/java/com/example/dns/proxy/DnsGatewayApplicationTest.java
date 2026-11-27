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

package com.example.dns.proxy;

import com.example.dns.config.ConfigValidationException;
import com.example.dns.config.DnsConfig;
import com.example.dns.proxy.secure.SecureDnsTestSupport;
import com.example.dns.upstream.UpstreamEndpoint;
import com.example.dns.upstream.UpstreamProtocol;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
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
import java.util.Map;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class DnsGatewayApplicationTest {

    @TempDir
    Path tempDir;

    @Test
    void startAssemblesAllComponentsAndStopShutsDown() throws Exception {
        int udpPort = pickFreePort();
        int tcpPort = pickFreePort();
        int webPort = pickFreePort();
        Path configFile = writeConfig(udpPort, tcpPort, webPort, true);
        Files.writeString(tempDir.resolve("user-rules.tsv"),
                "blocklist|||dynamic-rule.example^", StandardCharsets.UTF_8);

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        app.start();
        try {
            assertTrue(app.isStarted());
            assertNotNull(app.udpServer());
            assertNotNull(app.tcpServer());
            assertEquals(udpPort, app.udpServer().localAddress().getPort());
            assertEquals(tcpPort, app.tcpServer().localAddress().getPort());
            assertNotNull(app.metrics());
            assertNotNull(app.queryLog());
            assertNotNull(app.queryGuard());
            assertNotNull(app.webAdmin());
            assertEquals(webPort, app.webAdmin().port());
            assertEquals(1, app.ruleService().blockRules().size()
                    + app.ruleService().allowRules().size());
        } finally {
            app.close();
        }
        assertFalse(app.isStarted());
        assertTrue(app.queryGuard().isClosed(), "Gateway.close() 必须关闭全局预测闸门采样器");

        // 端口已释放：UDP socket 可重新绑定
        try (DatagramSocket probe = new DatagramSocket(new InetSocketAddress("127.0.0.1", udpPort))) {
            assertTrue(probe.isBound());
        }
    }

    @Test
    void webAdminLoginWorksAfterBootstrap() throws Exception {
        int webPort = pickFreePort();
        Path configFile = writeConfig(pickFreePort(), pickFreePort(), webPort, true);

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        app.start();
        try {
            HttpClient client = HttpClient.newHttpClient();
            HttpRequest login = HttpRequest.newBuilder(
                            URI.create("http://127.0.0.1:" + webPort + "/api/auth/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(
                            "{\"username\":\"admin\",\"password\":\"admin\"}",
                            StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = client.send(login, HttpResponse.BodyHandlers.ofString());
            assertEquals(200, response.statusCode());
            assertTrue(response.body().contains("token"));
        } finally {
            app.close();
        }
    }

    @Test
    void 同时修改upstreams与upstream只重建一次上游转发器() throws Exception {
        int webPort = pickFreePort();
        Path configFile = writeConfig(pickFreePort(), pickFreePort(), webPort, false);

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        app.start();
        ByteArrayOutputStream hotLog = new ByteArrayOutputStream();
        PrintStream originalOut = System.out;
        try {
            System.setOut(new PrintStream(hotLog, true, StandardCharsets.UTF_8));
            Map<String, Object> patch = new java.util.LinkedHashMap<>();
            patch.put("upstreams",
                    List.of(Map.of("address", "127.0.0.1:2", "protocol", "UDP")));
            patch.put("upstream", Map.of("strategy", "PARALLEL"));
            app.configManager().updateOverlay(patch);
        } finally {
            System.setOut(originalOut);
            app.close();
        }
        long rebuilds = hotLog.toString(StandardCharsets.UTF_8).lines()
                .filter(line -> line.contains("[HOT] 上游配置已热更新"))
                .count();
        assertEquals(1, rebuilds,
                "upstreams 与 upstream 同时变更时，监听器各回调一次但只能重建一次上游转发器");
    }

    @Test
    void portInUseFailsFastWithPortInUseException() throws Exception {
        int udpPort = pickFreePort();
        Path configFile = writeConfig(udpPort, pickFreePort(), pickFreePort(), false);

        try (DatagramSocket occupied = new DatagramSocket(
                new InetSocketAddress("127.0.0.1", udpPort))) {
            DnsGatewayApplication app = DnsGatewayApplication.builder()
                    .configFiles(List.of(configFile))
                    .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                    .gracePeriodMs(0)
                    .build();
            assertThrows(DnsGatewayApplication.PortInUseException.class, app::start);
            assertFalse(app.isStarted());
            assertTrue(app.queryGuard().isClosed(), "启动失败回滚必须关闭预测闸门采样器");
        }
    }

    @Test
    void invalidConfigFailsWithValidationException() throws Exception {
        Path configFile = tempDir.resolve("bad-config.yaml");
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: 99999
                  tcpPort: 0
                upstreams:
                  - address: 223.5.5.5
                    protocol: UDP
                """, StandardCharsets.UTF_8);

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        ConfigValidationException e = assertThrows(ConfigValidationException.class, app::start);
        assertFalse(e.errors().isEmpty());
        assertFalse(app.isStarted());
    }

    @Test
    void missingRuleFilesAreSkippedAndStartupSucceeds() throws Exception {
        Path configFile = tempDir.resolve("missing-rules.yaml");
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: 0
                upstreams:
                  - address: 127.0.0.1:1
                    protocol: UDP
                filter:
                  blocklists:
                    - %s
                web:
                  enabled: false
                """.formatted(pickFreePort(), tempDir.resolve("not-exists.txt")),
                StandardCharsets.UTF_8);

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        app.start();
        try {
            assertTrue(app.isStarted());
            assertNull(app.webAdmin());
            assertNull(app.tcpServer());
        } finally {
            app.close();
        }
    }

    @Test
    void closeIsIdempotent() throws Exception {
        Path configFile = writeConfig(pickFreePort(), 0, pickFreePort(), false);
        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        app.start();
        app.close();
        app.close();
        assertFalse(app.isStarted());
    }

    @Test
    void toEndpointParsesHostPortAndProtocolDefaults() {
        UpstreamEndpoint plain = DnsGatewayApplication.toEndpoint(
                new DnsConfig.UpstreamEntry("223.5.5.5", "UDP", 2));
        assertEquals("223.5.5.5", plain.address());
        assertEquals(53, plain.port());
        assertEquals(UpstreamProtocol.UDP, plain.protocol());

        UpstreamEndpoint withPort = DnsGatewayApplication.toEndpoint(
                new DnsConfig.UpstreamEntry("dns.example.com:8853", "DOT", 1));
        assertEquals("dns.example.com", withPort.address());
        assertEquals(8853, withPort.port());
        assertEquals(UpstreamProtocol.DOT, withPort.protocol());

        UpstreamEndpoint ipv6 = DnsGatewayApplication.toEndpoint(
                new DnsConfig.UpstreamEntry("2001:db8::1", "UDP", 1));
        assertEquals("2001:db8::1", ipv6.address());
        assertEquals(53, ipv6.port());
    }

    @Test
    void flattenPluginConfigExpandsNestedMaps() {
        Map<String, String> flat = DnsGatewayApplication.flattenPluginConfig(Map.of(
                "rate-limiter", Map.of("qps", 5000),
                "simple", "on"));
        assertEquals("5000", flat.get("rate-limiter.qps"));
        assertEquals("on", flat.get("simple"));
    }

    @Test
    void secureTransportsStartWhenEnabledAndReleaseOnClose() throws Exception {
        int udpPort = pickFreePort();
        int dotPort = pickFreePort();
        int dohPort = pickFreePort();
        int doqPort = pickFreePort();
        SecureDnsTestSupport.PemFiles pem = SecureDnsTestSupport.writePemFiles(tempDir, "gw-test");
        Path configFile = tempDir.resolve("secure-config.yaml");
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: 0
                  tls:
                    certFile: %s
                    keyFile: %s
                  dot:
                    enabled: true
                    port: %d
                  doh:
                    enabled: true
                    port: %d
                    path: /dns-query
                  doq:
                    enabled: true
                    port: %d
                upstreams:
                  - address: 127.0.0.1:1
                    protocol: UDP
                cache:
                  enabled: false
                logging:
                  queryLogEnabled: false
                web:
                  enabled: false
                """.formatted(udpPort, pem.certFile(), pem.keyFile(),
                dotPort, dohPort, doqPort), StandardCharsets.UTF_8);

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        app.start();
        try {
            assertTrue(app.isStarted());
            assertNotNull(app.dotServer());
            assertNotNull(app.dohServer());
            assertNotNull(app.doqServer());
            assertEquals(dotPort, app.dotServer().localAddress().getPort());
            assertEquals(dohPort, app.dohServer().localAddress().getPort());
            assertEquals(doqPort, app.doqServer().localAddress().getPort());
            assertEquals("DoT", app.dotServer().protocol());
            assertEquals("DoH", app.dohServer().protocol());
            assertEquals("DoQ", app.doqServer().protocol());
        } finally {
            app.close();
        }
        assertFalse(app.isStarted());
        // 安全传输端口已释放：TCP 可重绑 DoT/DoH 端口，UDP 可重绑 DoQ 端口
        try (ServerSocket probe = new ServerSocket(dotPort)) {
            assertTrue(probe.isBound());
        }
        try (DatagramSocket probe = new DatagramSocket(new InetSocketAddress("127.0.0.1", doqPort))) {
            assertTrue(probe.isBound());
        }
    }

    @Test
    void missingTlsMaterialFailsStartupWhenSecureEnabled() throws Exception {
        int udpPort = pickFreePort();
        int dotPort = pickFreePort();
        Path configFile = tempDir.resolve("secure-missing-cert.yaml");
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: 0
                  tls:
                    certFile: %s
                    keyFile: %s
                  dot:
                    enabled: true
                    port: %d
                upstreams:
                  - address: 127.0.0.1:1
                    protocol: UDP
                web:
                  enabled: false
                """.formatted(udpPort, tempDir.resolve("no-such-cert.pem"),
                tempDir.resolve("no-such-key.pem"), dotPort), StandardCharsets.UTF_8);

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        assertThrows(RuntimeException.class, app::start);
        assertFalse(app.isStarted());
        assertNull(app.dotServer());
        // UDP 端口已在失败回滚中释放
        try (DatagramSocket probe = new DatagramSocket(new InetSocketAddress("127.0.0.1", udpPort))) {
            assertTrue(probe.isBound());
        }
    }

    @Test
    void secureHostnameMatchingSanStartsSuccessfully() throws Exception {
        int udpPort = pickFreePort();
        int dotPort = pickFreePort();
        SecureDnsTestSupport.PemFiles pem = SecureDnsTestSupport.writePemFiles(tempDir, "gw-hostname-ok");
        Path configFile = tempDir.resolve("secure-hostname-ok.yaml");
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: 0
                  hostname: localhost
                  tls:
                    certFile: %s
                    keyFile: %s
                  dot:
                    enabled: true
                    port: %d
                upstreams:
                  - address: 127.0.0.1:1
                    protocol: UDP
                cache:
                  enabled: false
                logging:
                  queryLogEnabled: false
                web:
                  enabled: false
                """.formatted(udpPort, pem.certFile(), pem.keyFile(), dotPort), StandardCharsets.UTF_8);

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        app.start();
        try {
            assertTrue(app.isStarted());
            assertNotNull(app.dotServer());
            assertEquals("localhost", app.configManager().load().server().hostname());
        } finally {
            app.close();
        }
    }

    @Test
    void secureHostnameMismatchFailsStartupAndRollsBack() throws Exception {
        int udpPort = pickFreePort();
        int dotPort = pickFreePort();
        SecureDnsTestSupport.PemFiles pem = SecureDnsTestSupport.writePemFiles(tempDir, "gw-mismatch");
        Path configFile = tempDir.resolve("secure-mismatch.yaml");
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: 0
                  hostname: dns.example.com
                  tls:
                    certFile: %s
                    keyFile: %s
                  dot:
                    enabled: true
                    port: %d
                upstreams:
                  - address: 127.0.0.1:1
                    protocol: UDP
                web:
                  enabled: false
                """.formatted(udpPort, pem.certFile(), pem.keyFile(), dotPort), StandardCharsets.UTF_8);

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        DnsGatewayApplication.GatewayStartupException e = assertThrows(
                DnsGatewayApplication.GatewayStartupException.class, app::start);
        assertTrue(e.getMessage().contains("server.hostname=dns.example.com"),
                "错误信息应指出未覆盖域名: " + e.getMessage());
        assertTrue(e.getMessage().contains("localhost"), "错误信息应列出证书实际域名: " + e.getMessage());
        assertFalse(app.isStarted());
        assertNull(app.dotServer());
        try (DatagramSocket probe = new DatagramSocket(new InetSocketAddress("127.0.0.1", udpPort))) {
            assertTrue(probe.isBound());
        }
    }

    @Test
    void localRuleFileChangeTriggersAtomicReloadWithoutRestart() throws Exception {
        int udpPort = pickFreePort();
        Path configFile = writeConfig(udpPort, 0, pickFreePort(), false);
        Path blockFile = tempDir.resolve("block.txt");

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
        app.start();
        try {
            assertEquals(Rcode.NXDOMAIN, queryUdp(udpPort, "ads.example.test"));
            Files.writeString(blockFile,
                    "||ads.example.test^\n||hot-reload.example^\n", StandardCharsets.UTF_8);

            long deadline = System.currentTimeMillis() + 8_000;
            int rcode = Rcode.NOERROR;
            while (System.currentTimeMillis() < deadline) {
                rcode = queryUdp(udpPort, "hot-reload.example");
                if (rcode == Rcode.NXDOMAIN) {
                    break;
                }
                Thread.sleep(300);
            }
            assertEquals(Rcode.NXDOMAIN, rcode, "规则文件修改后应自动重建引擎并生效");
            assertEquals(Rcode.NXDOMAIN, queryUdp(udpPort, "ads.example.test"));
        } finally {
            app.close();
        }
    }

    @Test
    void restartRebindsSamePortsAndServesAgain() throws Exception {
        int udpPort = pickFreePort();
        int webPort = pickFreePort();
        Path configFile = writeConfig(udpPort, 0, webPort, true);

        DnsGatewayApplication app = DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .exitOnShutdown(false)
                .build();
        app.start();
        try {
            assertEquals(Rcode.NXDOMAIN, queryUdp(udpPort, "ads.example.test"));
            app.restart();
            assertTrue(app.isStarted());
            assertEquals(udpPort, app.udpServer().localAddress().getPort());
            assertEquals(webPort, app.webAdmin().port());
            assertEquals(Rcode.NXDOMAIN, queryUdp(udpPort, "ads.example.test"));
        } finally {
            app.close();
        }
    }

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

    private Path writeConfig(int udpPort, int tcpPort, int webPort, boolean webEnabled)
            throws IOException {
        Path blockFile = tempDir.resolve("block.txt");
        Files.writeString(blockFile, "||ads.example.test^", StandardCharsets.UTF_8);
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: %d
                upstreams:
                  - address: 127.0.0.1:1
                    protocol: UDP
                filter:
                  blocklists:
                    - %s
                cache:
                  enabled: true
                storage:
                  dataDir: %s
                logging:
                  queryLogEnabled: true
                  # v1.1.0-Beta3 起 queryLogPath/storageType 为已弃用残留字段：
                  # 故意保留以验证旧配置文件加载不报错（映射层静默忽略）
                  queryLogPath: %s
                  storageType: MEMORY
                web:
                  enabled: %s
                  bindAddress: 127.0.0.1
                  port: %d
                  adminUsername: admin
                  adminPassword: admin
                """.formatted(udpPort, tcpPort, blockFile, tempDir, tempDir.resolve("querylog"),
                webEnabled, webPort), StandardCharsets.UTF_8);
        return configFile;
    }

    private static int pickFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    // 场景：热更新只改查询方式、节点签名不变时，已熔断的节点必须继续被跳过
    @Test
    void 热更新保持节点签名时熔断状态不被重置() throws Exception {
        try (UpstreamStubDnsServer upstream =
                     new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.SERVFAIL)) {
            int udpPort = pickFreePort();
            Path configFile = writeUpstreamConfig(udpPort,
                    List.of("127.0.0.1:" + upstream.port()), "ROUND_ROBIN");
            DnsGatewayApplication app = buildApp(configFile);
            app.start();
            try {
                for (int i = 0; i < 3; i++) {
                    assertEquals(Rcode.SERVFAIL, queryUdp(udpPort, "circuit.example"),
                            "第 " + (i + 1) + " 次上游失败应按 SERVFAIL 透传");
                }
                assertEquals(3, upstream.receivedCount(),
                        "前置条件：3 次失败都必须真实打到上游");

                assertEquals(Rcode.SERVFAIL, queryUdp(udpPort, "circuit.example"));
                assertEquals(3, upstream.receivedCount(),
                        "连续失败达到阈值后，熔断 open 的节点必须被跳过，不再打上游");

                upstream.mode(UpstreamStubDnsServer.Mode.NOERROR);
                app.configManager().updateOverlay(Map.of(
                        "upstream", Map.of("strategy", "TREND_PREDICTION")));

                assertEquals(Rcode.SERVFAIL, queryUdp(udpPort, "circuit.example"),
                        "节点签名未变时不得重置熔断状态，已恢复的上游仍应被跳过");
                assertEquals(3, upstream.receivedCount(),
                        "熔断状态若被误重置，本次查询会再次打到上游（计数变为 4）");
            } finally {
                app.close();
            }
        }
    }

    // 场景：热更新保持节点签名时，RTT 指标条目必须被复用而不是被 retain 淘汰
    @Test
    void 热更新保持节点签名时RTT指标条目被复用() throws Exception {
        try (UpstreamStubDnsServer upstream =
                     new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR)) {
            int udpPort = pickFreePort();
            Path configFile = writeUpstreamConfig(udpPort,
                    List.of("127.0.0.1:" + upstream.port()), "TREND_PREDICTION");
            DnsGatewayApplication app = buildApp(configFile);
            app.start();
            try {
                assertEquals(Rcode.NOERROR, queryUdp(udpPort, "rtt.example"));
                assertEquals(Rcode.NOERROR, queryUdp(udpPort, "rtt.example"));
                assertEquals(2, upstream.receivedCount(),
                        "前置条件：两次查询都必须打到上游并记录 RTT 样本");

                app.configManager().updateOverlay(Map.of(
                        "upstream", Map.of("strategy", "PARALLEL")));

                String message = app.resetUpstreamState();
                assertTrue(message.contains("1 个上游节点"),
                        "热更新后节点指标条目必须仍在 registry 中（RTT 积分未被丢弃），实际: "
                                + message);
            } finally {
                app.close();
            }
        }
    }

    // 场景：resetStateOnUpdate=true 时，即使节点签名不变也必须强制清零熔断状态
    @Test
    void 保存时重置开关开启则强制清空熔断状态() throws Exception {
        try (UpstreamStubDnsServer upstream =
                     new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.SERVFAIL)) {
            int udpPort = pickFreePort();
            Path configFile = writeUpstreamConfig(udpPort,
                    List.of("127.0.0.1:" + upstream.port()), "ROUND_ROBIN");
            DnsGatewayApplication app = buildApp(configFile);
            app.start();
            try {
                for (int i = 0; i < 3; i++) {
                    assertEquals(Rcode.SERVFAIL, queryUdp(udpPort, "force-reset.example"));
                }
                assertEquals(3, upstream.receivedCount());
                assertEquals(Rcode.SERVFAIL, queryUdp(udpPort, "force-reset.example"));
                assertEquals(3, upstream.receivedCount(),
                        "前置条件：节点必须已因连续失败进入熔断 open");

                upstream.mode(UpstreamStubDnsServer.Mode.NOERROR);
                app.configManager().updateOverlay(Map.of("upstream",
                        Map.of("strategy", "ROUND_ROBIN", "resetStateOnUpdate", true)));

                assertEquals(Rcode.NOERROR, queryUdp(udpPort, "force-reset.example"),
                        "显式开启重置开关后熔断必须被清空，恢复的上游应立刻可用");
                assertEquals(4, upstream.receivedCount(), "重置后查询必须重新打到上游");
            } finally {
                app.close();
            }
        }
    }

    // 场景：删除上游节点后，registry 中该节点的条目必须被清理
    @Test
    void 删除节点后registry条目被清理() throws Exception {
        try (UpstreamStubDnsServer upstream =
                     new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR)) {
            int udpPort = pickFreePort();
            int removedPort = pickFreePort();
            Path configFile = writeUpstreamConfig(udpPort,
                    List.of("127.0.0.1:" + upstream.port(), "127.0.0.1:" + removedPort),
                    "TREND_PREDICTION");
            DnsGatewayApplication app = buildApp(configFile);
            app.start();
            try {
                assertTrue(app.resetUpstreamState().contains("2 个上游节点"),
                        "前置条件：两个节点都必须已注册指标条目");

                app.configManager().updateOverlay(Map.of("upstreams", List.of(
                        Map.of("address", "127.0.0.1:" + upstream.port(), "protocol", "UDP"))));

                String message = app.resetUpstreamState();
                assertTrue(message.contains("1 个上游节点"),
                        "删除节点后 registry 必须清理其条目，实际: " + message);
            } finally {
                app.close();
            }
        }
    }

    // 场景：热更新配置里的上游全部无效时，必须保持原上游继续服务（失败回滚）
    @Test
    void 上游配置全部无效时热更新失败并保持原上游() throws Exception {
        try (UpstreamStubDnsServer upstream =
                     new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR)) {
            int udpPort = pickFreePort();
            Path configFile = writeUpstreamConfig(udpPort,
                    List.of("127.0.0.1:" + upstream.port()), "ROUND_ROBIN");
            DnsGatewayApplication app = buildApp(configFile);
            app.start();
            try {
                assertEquals(Rcode.NOERROR, queryUdp(udpPort, "keep.example"));
                int receivedBefore = upstream.receivedCount();

                app.configManager().updateOverlay(Map.of("upstreams",
                        List.of(Map.of("address", "127.0.0.1:70000", "protocol", "UDP"))));

                assertEquals(Rcode.NOERROR, queryUdp(udpPort, "keep.example"),
                        "热更新失败后必须继续使用原上游，查询不得中断");
                assertEquals(receivedBefore + 1, upstream.receivedCount(),
                        "原上游仍应收到查询，说明无效配置未被装配");
            } finally {
                app.close();
            }
        }
    }

    private DnsGatewayApplication buildApp(Path configFile) {
        return DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
    }

    private Path writeUpstreamConfig(int udpPort, List<String> addresses, String strategy)
            throws IOException {
        StringBuilder upstreams = new StringBuilder();
        for (String address : addresses) {
            upstreams.append("  - address: ").append(address).append('\n')
                    .append("    protocol: UDP\n");
        }
        Path configFile = tempDir.resolve("upstream-config.yaml");
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: 0
                upstreams:
                %s
                upstream:
                  strategy: %s
                  resetStateOnUpdate: false
                cache:
                  enabled: false
                logging:
                  queryLogEnabled: false
                web:
                  enabled: false
                """.formatted(udpPort, upstreams.toString().stripTrailing(), strategy),
                StandardCharsets.UTF_8);
        return configFile;
    }

    /** 温度缓存（频率感知动态 TTL）默认开启；caffeine 仅作为显式回滚开关。 */
    @Test
    void 默认缓存引擎为频率感知() {
        assertTrue(DnsGatewayApplication.isFrequencyEngineSelected(null), "未配置时默认频率感知");
        assertTrue(DnsGatewayApplication.isFrequencyEngineSelected(""), "空值默认频率感知");
        assertTrue(DnsGatewayApplication.isFrequencyEngineSelected("frequency"));
        assertTrue(DnsGatewayApplication.isFrequencyEngineSelected(" FREQUENCY "));
        assertTrue(DnsGatewayApplication.isFrequencyEngineSelected("unknown-engine"),
                "未知值告警后仍按默认频率感知");
        assertFalse(DnsGatewayApplication.isFrequencyEngineSelected("caffeine"),
                "显式 caffeine 才回退标准引擎");
        assertFalse(DnsGatewayApplication.isFrequencyEngineSelected(" Caffeine "));
    }
}