package com.example.dns.proxy.secure;

import com.example.dns.proxy.DnsGatewayApplication;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.Message;
import org.xbill.DNS.Section;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Base64;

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