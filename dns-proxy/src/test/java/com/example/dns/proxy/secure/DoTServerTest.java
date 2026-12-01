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

import com.example.dns.api.DnsResponse;
import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.proxy.DnsGatewayApplication;
import com.example.dns.proxy.DnsHandlerPipeline;
import com.example.dns.proxy.DnsServerHandler;
import com.example.dns.proxy.concurrent.PredictiveVirtualThreadGuard;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.DClass;

import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DoTServerTest {

    @TempDir
    Path tempDir;

    @Test
    void answersQueryOverTls() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial());
        try {
            server.start();
            assertTrue(server.isRunning());
            assertEquals("DoT", server.protocol());
            try (SSLSocket socket = openTrustingSocket(server.localAddress().getPort())) {
                socket.setSoTimeout(5_000);
                DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                DataInputStream in = new DataInputStream(socket.getInputStream());
                byte[] query = buildQuery().toWire();
                out.writeShort(query.length);
                out.write(query);
                out.flush();
                int length = in.readUnsignedShort();
                assertTrue(length > 0, "响应帧长度应为正");
                byte[] payload = new byte[length];
                in.readFully(payload);
                Message response = new Message(payload);
                assertEquals(0, response.getHeader().getRcode(), "应为 NOERROR");
                assertEquals(1, response.getSection(Section.ANSWER).size(), "应含 1 条答案");
                assertEquals("1.2.3.4", response.getSection(Section.ANSWER).get(0).rdataToString());
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void supportsMultipleQueriesOnOneConnection() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial());
        try {
            server.start();
            try (SSLSocket socket = openTrustingSocket(server.localAddress().getPort())) {
                socket.setSoTimeout(5_000);
                DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                DataInputStream in = new DataInputStream(socket.getInputStream());
                for (int i = 0; i < 3; i++) {
                    Message request = buildQuery();
                    byte[] query = request.toWire();
                    out.writeShort(query.length);
                    out.write(query);
                    out.flush();
                    int length = in.readUnsignedShort();
                    byte[] payload = new byte[length];
                    in.readFully(payload);
                    Message response = new Message(payload);
                    assertEquals(0, response.getHeader().getRcode());
                    assertEquals(request.getHeader().getID(), response.getHeader().getID(),
                            "响应应匹配请求 ID");
                }
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void idleConnectionIsClosed() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial(), 1, null);
        try {
            server.start();
            try (SSLSocket socket = openTrustingSocket(server.localAddress().getPort())) {
                socket.setSoTimeout(5_000);
                DataInputStream in = new DataInputStream(socket.getInputStream());
                boolean closed;
                try {
                    closed = in.read() == -1;
                } catch (IOException expected) {
                    closed = true;
                }
                assertTrue(closed, "空闲连接应被服务端关闭");
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void zeroLengthFrameClosesConnection() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial());
        try {
            server.start();
            try (SSLSocket socket = openTrustingSocket(server.localAddress().getPort())) {
                socket.setSoTimeout(5_000);
                DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                DataInputStream in = new DataInputStream(socket.getInputStream());
                out.writeShort(0);
                out.flush();
                boolean closed;
                try {
                    closed = in.read() == -1;
                } catch (IOException expected) {
                    closed = true;
                }
                assertTrue(closed, "零长度帧应导致服务端关闭连接");
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void negotiatesTls12WhenClientRequiresIt() throws Exception {
        // 显式过渡配置：minVersion=TLSv1.2 时服务端启用 1.2/1.3，仅支持 1.2 的客户端应握手成功
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial(), null, "TLSv1.2");
        try {
            server.start();
            try (SSLSocket socket = openTrustingSocket(server.localAddress().getPort(), "TLSv1.2")) {
                assertEquals("TLSv1.2", socket.getSession().getProtocol(),
                        "显式配置 TLSv1.2 过渡时，仅支持 TLSv1.2 的客户端应握手成功");
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void dotRespectsConfiguredMinVersion() throws Exception {
        // 配置 TLSv1.3：仅 TLSv1.3 客户端可握手，TLSv1.2 客户端必须被拒绝
        DoTServer server13 = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial(), null, "TLSv1.3");
        try {
            server13.start();
            int port13 = server13.localAddress().getPort();
            try (SSLSocket socket = openTrustingSocket(port13, "TLSv1.3")) {
                assertEquals("TLSv1.3", socket.getSession().getProtocol(),
                        "minVersion=TLSv1.3 时应以 TLSv1.3 握手");
            }
            assertThrows(Exception.class, () -> {
                try (SSLSocket ignored = openTrustingSocket(port13, "TLSv1.2")) {
                    ignored.getOutputStream().write(1);
                }
            }, "minVersion=TLSv1.3 时 TLSv1.2 客户端必须握手失败");
        } finally {
            server13.stop();
        }

        // 配置 TLSv1.2（过渡）：1.2 与 1.3 客户端均可握手，不再强制纯 1.2
        DoTServer server12 = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial(), null, "TLSv1.2");
        try {
            server12.start();
            int port12 = server12.localAddress().getPort();
            try (SSLSocket socket = openTrustingSocket(port12, "TLSv1.2")) {
                assertEquals("TLSv1.2", socket.getSession().getProtocol());
            }
            try (SSLSocket socket = openTrustingSocket(port12, "TLSv1.3")) {
                assertEquals("TLSv1.3", socket.getSession().getProtocol());
            }
        } finally {
            server12.stop();
        }
    }

    @Test
    void dotDefaultsToTls13() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial());
        try {
            server.start();
            try (SSLSocket socket = openTrustingSocket(
                    server.localAddress().getPort(), "TLSv1.3")) {
                assertEquals("TLSv1.3", socket.getSession().getProtocol(),
                        "DoT 默认（未配置 minVersion）必须以 TLSv1.3 握手");
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void ignoresClientAlpnExtension() throws Exception {
        // 默认 TLSv1.3 与过渡 TLSv1.2 配置下都必须禁用 ALPN（RFC 7858 契约）
        for (String minVersion : new String[]{"TLSv1.3", "TLSv1.2"}) {
            DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                    newHandler(), generateTlsMaterial(), null, minVersion);
            try {
                server.start();
                try (SSLSocket socket = openTrustingSocket(
                        server.localAddress().getPort(), new String[0], "h2", "dot")) {
                    String negotiated = socket.getApplicationProtocol();
                    assertTrue(negotiated == null || negotiated.isEmpty(),
                            "DoT 必须彻底忽略客户端 ALPN 扩展，不得协商任何协议"
                                    + "（minVersion=" + minVersion + "）: " + negotiated);
                }
            } finally {
                server.stop();
            }
        }
    }

    @Test
    void acceptsArbitrarySniAndAlwaysPresentsCurrentCertificate() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial());
        try {
            server.start();
            // 客户端 SNI 不在证书 SAN 中：服务端不得做任何 SNI 校验，必须照常下发当前证书
            try (SSLSocket socket = openTrustingSocketWithSni(
                    server.localAddress().getPort(), "TLSv1.3", "not-in-cert.example.org")) {
                assertEquals("TLSv1.3", socket.getSession().getProtocol());
                X509Certificate leaf = (X509Certificate) socket.getSession().getPeerCertificates()[0];
                assertTrue(leaf.getSubjectX500Principal().getName().contains("CN=localhost"),
                        "任何 SNI（含证书未覆盖的域名）都应下发当前证书: "
                                + leaf.getSubjectX500Principal());
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void rejectsLegacyTlsVersions() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial());
        try {
            server.start();
            int port = server.localAddress().getPort();
            assertThrows(Exception.class, () -> {
                try (SSLSocket ignored = openTrustingSocket(port, "TLSv1.1")) {
                    ignored.getOutputStream().write(1);
                }
            });
        } finally {
            server.stop();
        }
    }

    @Test
    void portInUseFailsFast() throws Exception {
        int port = pickFreePort();
        try (ServerSocket occupied = new ServerSocket()) {
            occupied.bind(new InetSocketAddress("127.0.0.1", port));
            DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", port),
                    newHandler(), generateTlsMaterial());
            assertThrows(DnsGatewayApplication.PortInUseException.class, server::start);
            server.stop();
        }
    }

    @Test
    void stopIsIdempotentAndReleasesPort() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial());
        server.start();
        int port = server.localAddress().getPort();
        server.stop();
        server.stop();
        try (ServerSocket rebound = new ServerSocket()) {
            rebound.bind(new InetSocketAddress("127.0.0.1", port));
        }
    }

    @Test
    void rejectsWithServfailWhenPredictiveGuardExhausted() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (PredictiveVirtualThreadGuard guard = new PredictiveVirtualThreadGuard(
                1, 1, 8.0, 1, 1, 0, () -> 0)) {
            DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                    SecureDnsTestSupport.newBlockingHandler(entered, release),
                    generateTlsMaterial(), null, "TLSv1.2", guard);
            try {
                server.start();
                try (SSLSocket socket = openTrustingSocket(server.localAddress().getPort())) {
                    socket.setSoTimeout(5_000);
                    DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                    DataInputStream in = new DataInputStream(socket.getInputStream());

                    Message first = buildQuery();
                    writeFrame(out, first);
                    assertTrue(entered.await(2, TimeUnit.SECONDS), "首个查询应进入流水线");
                    assertEquals(1, guard.activeVirtualThreads(), "首个查询应占用唯一许可");

                    Message second = buildQuery();
                    writeFrame(out, second);
                    Message rejected = readFrame(in);
                    assertEquals(Rcode.SERVFAIL, rejected.getHeader().getRcode(),
                            "闸门拒绝必须回 SERVFAIL");
                    assertEquals(second.getHeader().getID(), rejected.getHeader().getID(),
                            "SERVFAIL 必须复用原查询 ID");
                    assertEquals(1, guard.rejectedTasks(), "拒绝计数应为 1");
                    assertEquals(1, guard.activeVirtualThreads(),
                            "拒绝不得创建额外虚拟线程");

                    release.countDown();
                    Message firstResponse = readFrame(in);
                    assertEquals(Rcode.NOERROR, firstResponse.getHeader().getRcode(),
                            "释放许可后首个查询应正常返回");
                }
            } finally {
                server.stop();
            }
        }
    }

    private static void writeFrame(DataOutputStream out, Message query) throws IOException {
        byte[] wire = query.toWire();
        out.writeShort(wire.length);
        out.write(wire);
        out.flush();
    }

    private static Message readFrame(DataInputStream in) throws IOException {
        int length = in.readUnsignedShort();
        byte[] payload = new byte[length];
        in.readFully(payload);
        return new Message(payload);
    }

    private static DnsServerHandler newHandler() {
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                null, null,
                request -> CompletableFuture.completedFuture(
                        ResponseFactory.noerror(request.id(),
                                ResponseFactory.a(request.normalizedQname(), 60, "1.2.3.4"))),
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        return new DnsServerHandler(new DnsjavaCodec(), pipeline);
    }

    private static Message buildQuery() {
        Record question = Record.newRecord(
                Name.fromConstantString("www.example.com."), Type.A, DClass.IN);
        return Message.newQuery(question);
    }

    private TlsMaterial generateTlsMaterial() throws Exception {
        Path keyStorePath = tempDir.resolve("dot-test-" + System.nanoTime() + ".p12");
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        String keytool = Path.of(System.getProperty("java.home"), "bin",
                windows ? "keytool.exe" : "keytool").toString();
        Process process = new ProcessBuilder(keytool, "-genkeypair", "-alias", "dot-test",
                        "-keyalg", "RSA", "-keysize", "2048", "-storetype", "PKCS12",
                        "-keystore", keyStorePath.toString(), "-storepass", "changeit",
                        "-keypass", "changeit", "-validity", "1", "-dname", "CN=localhost")
                .redirectErrorStream(true)
                .start();
        int exit = process.waitFor();
        assertEquals(0, exit, "keytool 生成测试证书失败: "
                + new String(process.getInputStream().readAllBytes()));
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keyStorePath)) {
            keyStore.load(in, "changeit".toCharArray());
        }
        PrivateKey privateKey = (PrivateKey) keyStore.getKey("dot-test", "changeit".toCharArray());
        List<X509Certificate> chain = Arrays.stream(keyStore.getCertificateChain("dot-test"))
                .map(X509Certificate.class::cast)
                .toList();
        return new TlsMaterial(privateKey, chain);
    }

    private static SSLSocket openTrustingSocket(int port) throws Exception {
        return openTrustingSocket(port, new String[0]);
    }

    private static SSLSocket openTrustingSocket(int port, String... protocols) throws Exception {
        return openTrustingSocket(port, protocols, new String[0]);
    }

    private static SSLSocket openTrustingSocket(int port, String[] protocols, String... alpnProtocols)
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
        if (protocols.length > 0) {
            socket.setEnabledProtocols(protocols);
        }
        if (alpnProtocols.length > 0) {
            SSLParameters parameters = socket.getSSLParameters();
            parameters.setApplicationProtocols(alpnProtocols);
            socket.setSSLParameters(parameters);
        }

        socket.startHandshake();
        return socket;
    }

    private static SSLSocket openTrustingSocketWithSni(int port, String protocol, String sni)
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
        SSLParameters parameters = socket.getSSLParameters();
        parameters.setServerNames(List.of(new SNIHostName(sni)));
        socket.setSSLParameters(parameters);
        socket.startHandshake();
        return socket;
    }

    private static int pickFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    /**
     * Test scenario: Slowloris 攻击者完成 TLS 握手后只发 1 个字节（半截长度前缀）并保持——
     * 绝对存活时间（maxRequestSeconds=1）到点必须强制断开。IdleStateHandler 的 30 秒
     * 空闲语义会被这种"慢速滴灌"绕过，绝对时限不提供任何续命路径。
     */
    @Test
    void slowlorisConnectionKilledByAbsoluteTimeout() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial(), 30, null, null, null, 1, null);
        try {
            server.start();
            try (SSLSocket socket = openTrustingSocket(server.localAddress().getPort())) {
                socket.setSoTimeout(5_000);
                DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                out.writeByte(0x01);
                out.flush();

                long startNanos = System.nanoTime();
                int read = socket.getInputStream().read();
                long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000;

                assertEquals(-1, read, "慢速连接（半截报文不发完）必须在绝对时限后被强制断开");
                assertTrue(elapsedMs < 2_500 && elapsedMs >= 300,
                        "断开必须发生在 1 秒绝对窗口附近: " + elapsedMs + "ms");
            }
        } finally {
            server.stop();
        }
    }

    /**
     * Test scenario: 正常客户端 Keep-Alive 复用不受绝对时限误杀——完整收发一个请求后
     * 空闲 1.5 秒（超过 maxRequestSeconds=1）再发第二个请求仍正常应答
     * （绝对时限只针对"连了不发/发了半截"，空闲回收由 IdleStateHandler 30 秒承担）。
     */
    @Test
    void keepAliveReuseNotKilledByAbsoluteTimeout() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial(), 30, null, null, null, 1, null);
        try {
            server.start();
            try (SSLSocket socket = openTrustingSocket(server.localAddress().getPort())) {
                socket.setSoTimeout(5_000);
                DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                DataInputStream in = new DataInputStream(socket.getInputStream());

                Message first = buildQuery();
                byte[] wire = first.toWire();
                out.writeShort(wire.length);
                out.write(wire);
                out.flush();
                int length = in.readUnsignedShort();
                byte[] payload = new byte[length];
                in.readFully(payload);
                assertEquals(first.getHeader().getID(),
                        new Message(payload).getHeader().getID(), "首个请求必须正常应答");

                Thread.sleep(1_500);
                Message second = buildQuery();
                byte[] wire2 = second.toWire();
                out.writeShort(wire2.length);
                out.write(wire2);
                out.flush();
                int length2 = in.readUnsignedShort();
                byte[] payload2 = new byte[length2];
                in.readFully(payload2);
                assertEquals(second.getHeader().getID(),
                        new Message(payload2).getHeader().getID(),
                        "报文间隔超过绝对时限的 Keep-Alive 复用不得被误杀（帧间窗口 5s 内放行）");
            }
        } finally {
            server.stop();
        }
    }

    /**
     * Test scenario: MiMO 二阶修复回归——帧间空洞（红队 PoC 实测 90.4s 存活）。
     * 完整查询应答后静默超过帧间最大允许间隔（5s）：旧实现 REQUEST_COMPLETE 后
     * 取消守卫、退化为 IdleStateHandler，攻击者帧间字节滴漏可无限保活；修复后
     * 帧间窗口到点必须强制断开。
     */
    @Test
    void silentKeepAliveAfterResponseKilledByFrameGapWindow() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial(), 30, null, null, null, 2, null);
        try {
            server.start();
            try (SSLSocket socket = openTrustingSocket(server.localAddress().getPort())) {
                socket.setSoTimeout(9_000);
                DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                DataInputStream in = new DataInputStream(socket.getInputStream());

                Message first = buildQuery();
                byte[] wire = first.toWire();
                out.writeShort(wire.length);
                out.write(wire);
                out.flush();
                int length = in.readUnsignedShort();
                in.readFully(new byte[length]); // 响应收齐：进入帧间窗口（5s）

                long startNanos = System.nanoTime();
                int read = socket.getInputStream().read();
                long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000;

                assertEquals(-1, read, "响应后静默超过帧间间隔（5s）必须被强制断开");
                assertTrue(elapsedMs >= 3_500 && elapsedMs < 8_000,
                        "断开必须发生在帧间窗口（5s）附近而不是 30s 空闲到点: " + elapsedMs + "ms");
            }
        } finally {
            server.stop();
        }
    }

    /**
     * Test scenario: 帧间窗口内的正常复用不受影响——响应后 3s（已超过
     * maxRequestSeconds=1 的旧绝对窗口、但远小于 5s 帧间间隔）再发第二个请求
     * 仍正常应答，证明帧间窗口的放行区间界定正确。
     */
    @Test
    void reuseWithinFrameGapWindowStillWorks() throws Exception {
        DoTServer server = new DoTServer(new InetSocketAddress("127.0.0.1", 0),
                newHandler(), generateTlsMaterial(), 30, null, null, null, 1, null);
        try {
            server.start();
            try (SSLSocket socket = openTrustingSocket(server.localAddress().getPort())) {
                socket.setSoTimeout(5_000);
                DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                DataInputStream in = new DataInputStream(socket.getInputStream());

                Message first = buildQuery();
                byte[] wire = first.toWire();
                out.writeShort(wire.length);
                out.write(wire);
                out.flush();
                int length = in.readUnsignedShort();
                byte[] payload1 = new byte[length];
                in.readFully(payload1);
                assertEquals(first.getHeader().getID(),
                        new Message(payload1).getHeader().getID(),
                        "首个请求必须正常应答");

                Thread.sleep(3_000);
                Message second = buildQuery();
                byte[] wire2 = second.toWire();
                out.writeShort(wire2.length);
                out.write(wire2);
                out.flush();
                int length2 = in.readUnsignedShort();
                byte[] payload2 = new byte[length2];
                in.readFully(payload2);
                assertEquals(second.getHeader().getID(),
                        new Message(payload2).getHeader().getID(),
                        "帧间窗口（5s）内的 Keep-Alive 复用必须正常应答");
            }
        } finally {
            server.stop();
        }
    }
}