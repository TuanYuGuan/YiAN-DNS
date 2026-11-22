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

package com.example.dns.proxy.secure;

import com.example.dns.proxy.DnsGatewayApplication;
import com.example.dns.proxy.concurrent.PredictiveVirtualThreadGuard;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.Message;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Section;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.SocketException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Base64;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DoHServerTest {

    private static final String DNS_MEDIA_TYPE = "application/dns-message";

    @TempDir
    Path tempDir;

    @Test
    void answersPostQueryOverHttp2() throws Exception {
        DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        try {
            server.start();
            assertTrue(server.isRunning());
            assertEquals("DoH", server.protocol());
            HttpClient client = newHttpClient();
            byte[] query = SecureDnsTestSupport.buildQuery().toWire();
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(dohUri(server, "/dns-query"))
                    .header("Content-Type", DNS_MEDIA_TYPE)
                    .header("Accept", DNS_MEDIA_TYPE)
                    .timeout(Duration.ofSeconds(5))
                    .POST(HttpRequest.BodyPublishers.ofByteArray(query))
                    .build();
            HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(200, response.statusCode());
            assertEquals(DNS_MEDIA_TYPE, response.headers().firstValue("content-type").orElseThrow());
            Message dns = new Message(response.body());
            assertEquals(0, dns.getHeader().getRcode(), "应为 NOERROR");
            assertEquals(1, dns.getSection(Section.ANSWER).size(), "应含 1 条答案");
            assertEquals("1.2.3.4", dns.getSection(Section.ANSWER).get(0).rdataToString());
        } finally {
            server.stop();
        }
    }

    @Test
    void answersGetQueryWithBase64Url() throws Exception {
        DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        try {
            server.start();
            HttpClient client = newHttpClient();
            byte[] query = SecureDnsTestSupport.buildQuery().toWire();
            String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(query);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(dohUri(server, "/dns-query") + "?dns=" + encoded))
                    .header("Accept", DNS_MEDIA_TYPE)
                    .timeout(Duration.ofSeconds(5))
                    .GET()
                    .build();
            HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(200, response.statusCode());
            Message dns = new Message(response.body());
            assertEquals(0, dns.getHeader().getRcode());
            assertEquals(1, dns.getSection(Section.ANSWER).size());
        } finally {
            server.stop();
        }
    }

    @Test
    void supportsHttp11PostAndGet() throws Exception {
        DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        try {
            server.start();
            HttpClient client = newHttp11Client();
            byte[] query = SecureDnsTestSupport.buildQuery().toWire();
            HttpRequest post = HttpRequest.newBuilder()
                    .uri(dohUri(server, "/dns-query"))
                    .header("Content-Type", DNS_MEDIA_TYPE)
                    .timeout(Duration.ofSeconds(5))
                    .POST(HttpRequest.BodyPublishers.ofByteArray(query))
                    .build();
            HttpResponse<byte[]> postResponse = client.send(post, HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(200, postResponse.statusCode());
            assertEquals(HttpClient.Version.HTTP_1_1, postResponse.version());
            Message dns = new Message(postResponse.body());
            assertEquals(0, dns.getHeader().getRcode());
            assertEquals("1.2.3.4", dns.getSection(Section.ANSWER).get(0).rdataToString());

            String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(query);
            HttpRequest get = HttpRequest.newBuilder()
                    .uri(URI.create(dohUri(server, "/dns-query") + "?dns=" + encoded))
                    .timeout(Duration.ofSeconds(5))
                    .GET()
                    .build();
            assertEquals(200, client.send(get, HttpResponse.BodyHandlers.ofByteArray()).statusCode());
        } finally {
            server.stop();
        }
    }

    @Test
    void wrongPathReturns404() throws Exception {
        DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        try {
            server.start();
            HttpClient client = newHttpClient();
            byte[] query = SecureDnsTestSupport.buildQuery().toWire();
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(dohUri(server, "/not-dns"))
                    .header("Content-Type", DNS_MEDIA_TYPE)
                    .timeout(Duration.ofSeconds(5))
                    .POST(HttpRequest.BodyPublishers.ofByteArray(query))
                    .build();
            HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(404, response.statusCode());
        } finally {
            server.stop();
        }
    }

    @Test
    void getWithoutDnsParamReturns400() throws Exception {
        DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        try {
            server.start();
            HttpClient client = newHttpClient();
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(dohUri(server, "/dns-query"))
                    .timeout(Duration.ofSeconds(5))
                    .GET()
                    .build();
            HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(400, response.statusCode());
        } finally {
            server.stop();
        }
    }

    @Test
    void portInUseFailsFast() throws Exception {
        int port = SecureDnsTestSupport.pickFreePort();
        try (ServerSocket occupied = new ServerSocket()) {
            occupied.bind(SecureDnsTestSupport.localhost(port));
            DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(port),
                    SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
            assertThrows(DnsGatewayApplication.PortInUseException.class, server::start);
            server.stop();
        }
    }

    @Test
    void stopIsIdempotentAndReleasesPort() throws Exception {
        DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        server.start();
        int port = server.localAddress().getPort();
        server.stop();
        server.stop();
        try (ServerSocket rebound = new ServerSocket()) {
            rebound.bind(SecureDnsTestSupport.localhost(port));
        }
    }

    @Test
    void servesHttp11OverTls12WhenConfigured() throws Exception {
        // 显式过渡配置：minVersion=TLSv1.2 时 HTTP/1.1 明文请求路径仍可用
        DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial(),
                "/dns-query", null, "TLSv1.2");
        try {
            server.start();
            try (SSLSocket socket = openTrustingSocketWithProtocol(
                    server.localAddress().getPort(), "TLSv1.2")) {
                assertEquals("TLSv1.2", socket.getSession().getProtocol(),
                        "显式配置 TLSv1.2 过渡时，仅支持 TLSv1.2 的客户端应握手成功");
                byte[] query = SecureDnsTestSupport.buildQuery().toWire();
                String header = "POST /dns-query HTTP/1.1\r\n"
                        + "Host: localhost\r\n"
                        + "Content-Type: application/dns-message\r\n"
                        + "Content-Length: " + query.length + "\r\n"
                        + "Connection: close\r\n\r\n";
                OutputStream out = socket.getOutputStream();
                out.write(header.getBytes(StandardCharsets.US_ASCII));
                out.write(query);
                out.flush();
                BufferedReader reader = new BufferedReader(new InputStreamReader(
                        socket.getInputStream(), StandardCharsets.ISO_8859_1));
                assertEquals("HTTP/1.1 200 OK", reader.readLine());
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void dohDefaultsToTls13() throws Exception {
        DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        try {
            server.start();
            int port = server.localAddress().getPort();
            try (SSLSocket socket = openTrustingSocketWithProtocol(port, "TLSv1.3")) {
                assertEquals("TLSv1.3", socket.getSession().getProtocol(),
                        "DoH 默认（未配置 minVersion）必须以 TLSv1.3 握手");
            }
            assertThrows(Exception.class, () -> {
                try (SSLSocket ignored = openTrustingSocketWithProtocol(port, "TLSv1.2")) {
                    ignored.getOutputStream().write(1);
                }
            }, "DoH 默认 minVersion=TLSv1.3 时 TLSv1.2 客户端必须握手失败");
        } finally {
            server.stop();
        }
    }

    @Test
    void rejectsAlpnWithoutCommonProtocolWithExplicitAlert() throws Exception {
        DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        try {
            server.start();
            int port = server.localAddress().getPort();
            // 服务端 selector 无交集时由 JDK 发送 no_application_protocol alert 或直接终止连接，
            // 两种表现都必须是"连接被拒绝"，而不是握手成功后静默保持。
            IOException error = assertThrows(IOException.class, () -> {
                try (SSLSocket socket = openTrustingSocketWithAlpn(port, new String[]{"h3"})) {
                    socket.getOutputStream().write(1);
                }
            });
            String message = error.getMessage() == null ? "" : error.getMessage().toLowerCase(Locale.ROOT);
            assertTrue(error instanceof SocketException
                            || message.contains("no_application_protocol")
                            || message.contains("application protocol"),
                    "ALPN 无交集应明确终止连接: " + error);
        } finally {
            server.stop();
        }
    }

    @Test
    void rejectsWithServfailWhenPredictiveGuardExhausted() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (PredictiveVirtualThreadGuard guard = new PredictiveVirtualThreadGuard(
                1, 1, 8.0, 1, 1, 0, () -> 0)) {
            DoHServer server = new DoHServer(SecureDnsTestSupport.localhost(0),
                    SecureDnsTestSupport.newBlockingHandler(entered, release),
                    tlsMaterial(), "/dns-query", null, "TLSv1.2", guard);
            try {
                server.start();
                HttpClient client = newHttpClient();
                byte[] query = SecureDnsTestSupport.buildQuery().toWire();
                HttpRequest post = HttpRequest.newBuilder()
                        .uri(dohUri(server, "/dns-query"))
                        .header("Content-Type", DNS_MEDIA_TYPE)
                        .timeout(Duration.ofSeconds(5))
                        .POST(HttpRequest.BodyPublishers.ofByteArray(query))
                        .build();

                CompletableFuture<HttpResponse<byte[]>> firstFuture =
                        client.sendAsync(post, HttpResponse.BodyHandlers.ofByteArray());
                assertTrue(entered.await(2, TimeUnit.SECONDS), "首个查询应进入流水线");
                assertEquals(1, guard.activeVirtualThreads(), "首个查询应占用唯一许可");

                HttpResponse<byte[]> second = client.send(post, HttpResponse.BodyHandlers.ofByteArray());
                assertEquals(200, second.statusCode(), "DoH 拒绝仍应返回 HTTP 200");
                Message rejected = new Message(second.body());
                assertEquals(Rcode.SERVFAIL, rejected.getHeader().getRcode(),
                        "闸门拒绝必须在 DNS 层返回 SERVFAIL");
                assertEquals(1, guard.rejectedTasks(), "拒绝计数应为 1");

                release.countDown();
                HttpResponse<byte[]> first = firstFuture.get(5, TimeUnit.SECONDS);
                assertEquals(200, first.statusCode());
                assertEquals(Rcode.NOERROR, new Message(first.body()).getHeader().getRcode(),
                        "释放许可后首个查询应正常返回");
            } finally {
                server.stop();
            }
        }
    }

    private static SSLSocket openTrustingSocketWithAlpn(int port, String[] protocols) throws Exception {
        SSLContext clientContext = SSLContext.getInstance("TLS");
        clientContext.init(null, new TrustManager[]{new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }}, new SecureRandom());
        SSLSocket socket = (SSLSocket) clientContext.getSocketFactory()
                .createSocket("127.0.0.1", port);
        socket.setUseClientMode(true);
        SSLParameters parameters = socket.getSSLParameters();
        parameters.setApplicationProtocols(protocols);
        socket.setSSLParameters(parameters);
        socket.startHandshake();
        return socket;
    }

    private static SSLSocket openTrustingSocketWithProtocol(int port, String protocol)
            throws Exception {
        SSLContext clientContext = SSLContext.getInstance("TLS");
        clientContext.init(null, new TrustManager[]{new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }}, new SecureRandom());
        SSLSocket socket = (SSLSocket) clientContext.getSocketFactory()
                .createSocket("127.0.0.1", port);
        socket.setUseClientMode(true);
        socket.setEnabledProtocols(new String[]{protocol});
        socket.startHandshake();
        return socket;
    }

    private TlsMaterial tlsMaterial() throws Exception {
        return SecureDnsTestSupport.generateTlsMaterial(tempDir, "doh-test");
    }

    private static URI dohUri(DoHServer server, String path) {
        InetSocketAddress address = server.localAddress();
        return URI.create("https://127.0.0.1:" + address.getPort() + path);
    }

    private static HttpClient newHttpClient() throws Exception {
        SSLContext clientContext = SSLContext.getInstance("TLS");
        clientContext.init(null, new TrustManager[]{new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }}, new SecureRandom());
        return HttpClient.newBuilder()
                .sslContext(clientContext)
                .version(HttpClient.Version.HTTP_2)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    /** HTTP/1.1 客户端（不启用 h2 ALPN），验证 RFC 8484 的 HTTP/1.1 兼容路径。 */
    private static HttpClient newHttp11Client() throws Exception {
        SSLContext clientContext = SSLContext.getInstance("TLS");
        clientContext.init(null, new TrustManager[]{new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }}, new SecureRandom());
        return HttpClient.newBuilder()
                .sslContext(clientContext)
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }
}