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

import java.io.IOException;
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

class DnsGatewayApplicationTest {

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
            assertNotNull(app.webAdmin());
            assertEquals(webPort, app.webAdmin().port());
            assertEquals(1, app.ruleService().blockRules().size()
                    + app.ruleService().allowRules().size());
        } finally {
            app.close();
        }
        assertFalse(app.isStarted());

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
                logging:
                  queryLogEnabled: true
                  queryLogPath: %s
                  storageType: MEMORY
                web:
                  enabled: %s
                  bindAddress: 127.0.0.1
                  port: %d
                  adminUsername: admin
                  adminPassword: admin
                """.formatted(udpPort, tcpPort, blockFile, tempDir.resolve("querylog"),
                webEnabled, webPort), StandardCharsets.UTF_8);
        return configFile;
    }

    private static int pickFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }
}