package com.example.dns.proxy;

import com.example.dns.config.ConfigValidationException;
import com.example.dns.config.DnsConfig;
import com.example.dns.upstream.UpstreamEndpoint;
import com.example.dns.upstream.UpstreamProtocol;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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