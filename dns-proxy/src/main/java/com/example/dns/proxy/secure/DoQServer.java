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
import com.example.dns.proxy.DnsServerHandler;
import com.example.dns.proxy.ListenBinding;
import com.example.dns.proxy.concurrent.PredictiveVirtualThreadGuard;
import net.luminis.quic.QuicConnection;
import net.luminis.quic.QuicStream;
import net.luminis.quic.core.Version;
import net.luminis.quic.log.NullLogger;
import net.luminis.quic.receive.Receiver;
import net.luminis.quic.server.ApplicationProtocolConnection;
import net.luminis.quic.server.ApplicationProtocolConnectionFactory;
import net.luminis.quic.server.ServerConnection;
import net.luminis.quic.server.ServerConnector;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicLong;

/**
 * DoQ 服务端（RFC 9250）：QUIC (UDP)，默认端口 853（可与 DoT 同端口共存），ALPN "doq"。
 * 使用 Kwik（net.luminis.quic，纯 Java QUIC，无任何 native 库）；受 Kwik TlsServerEngineFactory 限制，
 * 证书须为 RSA 密钥 + PEM（PKCS#8 明文私钥）。
 * 每条客户端发起的双向流承载一次查询：2 字节大端长度前缀 + 裸 DNS 报文（与 TCP 帧格式一致），
 * 响应写回同流后半关闭（FIN）；被链路丢弃的查询以 DOQ_REQUEST_DROP(0x07) reset 流表达（RFC 9250 §4.3）。
 * 查询处理在虚拟线程执行，不阻塞 Kwik 内部 IO 线程。
 */
public final class DoQServer implements SecureDnsServer {

    private static final int MAX_MESSAGE_LENGTH = 65_535;
    private static final String DOQ_ALPN = "doq";
    /** RFC 9250 §8.4：服务端选择不回答该查询（应用层丢弃）。 */
    private static final long DOQ_REQUEST_DROP = 0x07;

    /**
     * 拒绝日志节流间隔：拒绝计数每递增到 10_000 的整数倍才同步写一条 stderr，
     * 防止洪峰下逐条同步 WARN 把云服务器系统盘 I/O 打满。
     */
    private static final long REJECTED_LOG_INTERVAL = 10_000L;

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final TlsMaterial tlsMaterial;
    private final PredictiveVirtualThreadGuard guard;
    /** DoQ 数据面闸门拒绝累计计数（无锁，跨连接共享，热路径只递增）。 */
    private final AtomicLong rejectedQueries = new AtomicLong();

    private volatile boolean running;
    private DatagramSocket serverSocket;
    private ServerConnector serverConnector;
    private ExecutorService queryExecutor;

    public DoQServer(InetSocketAddress bindAddress, DnsServerHandler handler, TlsMaterial tlsMaterial) {
        this(bindAddress, handler, tlsMaterial, null);
    }

    /**
     * @param guard 全局预测性闸门；非空时每查询先取得许可再创建虚拟线程，
     *              拒绝时按 RFC 9250 重置流（DoQ 无 HTTP 状态码，无法在未读取 query 前构造 SERVFAIL）
     */
    public DoQServer(InetSocketAddress bindAddress, DnsServerHandler handler, TlsMaterial tlsMaterial,
                     PredictiveVirtualThreadGuard guard) {
        this.bindAddress = Objects.requireNonNull(bindAddress, "bindAddress");
        this.handler = Objects.requireNonNull(handler, "handler");
        this.tlsMaterial = Objects.requireNonNull(tlsMaterial, "tlsMaterial");
        this.guard = guard;
    }

    @Override
    public synchronized void start() {
        if (running) {
            throw new IllegalStateException("DoQ 服务已启动");
        }
        requireRsaPrivateKey();
        byte[] certificatePem = toCertificatePem(tlsMaterial.certificateChain());
        byte[] privateKeyPem = toPrivateKeyPem(tlsMaterial.privateKey());
        // Kwik 的 Receiver 直接使用本 socket 收发（receive + send(packet)），地址族对 Kwik 透明，
        // IPv6 双栈与 JDK UDP 同走“unbound → IPV6_V6ONLY=false → bind”三步；IPv4 行为不变。
        try {
            serverSocket = ListenBinding.openDatagramSocket(bindAddress);
        } catch (IOException e) {
            throw new DnsGatewayApplication.PortInUseException(
                    "DoQ", bindAddress.getPort(), e);
        }
        queryExecutor = null;
        if (guard == null) {
            queryExecutor = Executors.newThreadPerTaskExecutor(
                    Thread.ofVirtual().name("dns-doq-query-", 0).factory());
        }
        try {
            serverConnector = new ServerConnector(
                    serverSocket,
                    new ByteArrayInputStream(certificatePem),
                    new ByteArrayInputStream(privateKeyPem),
                    List.of(Version.QUIC_version_1, Version.QUIC_version_2),
                    false,
                    new NullLogger());
            serverConnector.registerApplicationProtocol(DOQ_ALPN,
                    new DoqConnectionFactory(handler, queryExecutor, guard, rejectedQueries));
            serverConnector.start();
        } catch (Exception e) {
            closeServerSocketQuietly();
            shutdownQueryExecutor();
            throw new TlsMaterialException("启动 DoQ 服务失败（请检查证书与私钥）: "
                    + e.getMessage(), e);
        }
        running = true;
    }

    @Override
    public synchronized void stop() {
        running = false;
        if (serverConnector != null) {
            // Kwik 0.8.6 无公开 stop：必须先经反射将 Receiver 置为关闭态，
            // 否则随后 close socket 触发其 abortCallback（System.exit(9)）直接杀死 JVM。
            shutdownReceiver(serverConnector);
            serverConnector = null;
        }
        closeServerSocketQuietly();
        shutdownQueryExecutor();
    }

    @Override
    public InetSocketAddress localAddress() {
        if (serverSocket != null && serverSocket.isBound()) {
            return new InetSocketAddress(serverSocket.getLocalAddress(), serverSocket.getLocalPort());
        }
        return bindAddress;
    }

    @Override
    public String protocol() {
        return "DoQ";
    }

    public boolean isRunning() {
        return running;
    }

    /** Kwik 仅支持 RSA 私钥（TlsServerEngineFactory 强制转 RSAPrivateKey），提前校验给出明确错误。 */
    private void requireRsaPrivateKey() {
        if (!(tlsMaterial.privateKey() instanceof RSAPrivateKey)) {
            throw new TlsMaterialException("DoQ(Kwik) 仅支持 RSA 私钥，当前私钥算法: "
                    + tlsMaterial.privateKey().getAlgorithm());
        }
    }

    /** 反射关闭 Kwik Receiver：置 isClosing 并打断接收线程，避免 close socket 触发 System.exit(9)。 */
    private static void shutdownReceiver(ServerConnector connector) {
        try {
            Field receiverField = ServerConnector.class.getDeclaredField("receiver");
            receiverField.setAccessible(true);
            Receiver receiver = (Receiver) receiverField.get(connector);
            receiver.shutdown();
        } catch (ReflectiveOperationException ignored) {
            // 反射失败时无法安全停机，静默继续；后续 close socket 可能触发 Kwik 内部退出
        }
    }

    private void closeServerSocketQuietly() {
        if (serverSocket != null) {
            serverSocket.close();
            serverSocket = null;
        }
    }

    private void shutdownQueryExecutor() {
        if (queryExecutor != null) {
            queryExecutor.shutdown();
            queryExecutor = null;
        }
    }

    /** 证书链转 PEM（Kwik readCertificates 识别 -----BEGIN CERTIFICATE----- 块并按运行时行尾剥离换行）。 */
    private static byte[] toCertificatePem(List<X509Certificate> chain) {
        String newline = System.lineSeparator();
        StringBuilder pem = new StringBuilder();
        for (X509Certificate certificate : chain) {
            try {
                pem.append("-----BEGIN CERTIFICATE-----").append(newline)
                        .append(Base64.getMimeEncoder(64, newline.getBytes(StandardCharsets.US_ASCII))
                                .encodeToString(certificate.getEncoded()))
                        .append(newline)
                        .append("-----END CERTIFICATE-----").append(newline);
            } catch (CertificateEncodingException e) {
                throw new TlsMaterialException("证书 DER 编码失败: " + e.getMessage(), e);
            }
        }
        return pem.toString().getBytes(StandardCharsets.US_ASCII);
    }

    /** 私钥转 PKCS#8 PEM（Kwik readPrivateKey 仅识别 -----BEGIN PRIVATE KEY----- 块）。 */
    private static byte[] toPrivateKeyPem(PrivateKey privateKey) {
        byte[] encoded = privateKey.getEncoded();
        if (encoded == null || !"PKCS#8".equals(privateKey.getFormat())) {
            throw new TlsMaterialException("DoQ(Kwik) 要求 PKCS#8 可导出格式私钥，当前格式: "
                    + privateKey.getFormat());
        }
        String newline = System.lineSeparator();
        String body = Base64.getMimeEncoder(64, newline.getBytes(StandardCharsets.US_ASCII))
                .encodeToString(encoded);
        return ("-----BEGIN PRIVATE KEY-----" + newline + body + newline
                + "-----END PRIVATE KEY-----" + newline).getBytes(StandardCharsets.US_ASCII);
    }

    /** DoQ 连接工厂：Kwik 每接受一条 QUIC 连接回调一次（ALPN 已由注册限定为 doq）。 */
    private static final class DoqConnectionFactory implements ApplicationProtocolConnectionFactory {

        private final DnsServerHandler handler;
        private final ExecutorService executor;
        private final PredictiveVirtualThreadGuard guard;
        private final AtomicLong rejectedQueries;

        DoqConnectionFactory(DnsServerHandler handler, ExecutorService executor,
                             PredictiveVirtualThreadGuard guard, AtomicLong rejectedQueries) {
            this.handler = handler;
            this.executor = executor;
            this.guard = guard;
            this.rejectedQueries = rejectedQueries;
        }

        @Override
        public ApplicationProtocolConnection createConnection(String alpn, QuicConnection connection) {
            InetAddress clientInetAddress = connection instanceof ServerConnection serverConnection
                    ? serverConnection.getInitialClientAddress()
                    : InetAddress.getLoopbackAddress();
            InetSocketAddress client = new InetSocketAddress(clientInetAddress, 0);
            return new DoqProtocolConnection(handler, executor, client, guard, rejectedQueries);
        }
    }

    /**
     * 单条 QUIC 连接上的 DoQ 协议逻辑（RFC 9250）：
     * 仅接受客户端发起的双向流；每流读取 2 字节长度前缀 + 一条查询，
     * 查询在虚拟线程执行，响应写回同流后半关闭（FIN）。
     */
    private static final class DoqProtocolConnection implements ApplicationProtocolConnection {

        private final DnsServerHandler handler;
        private final ExecutorService executor;
        private final InetSocketAddress client;
        private final PredictiveVirtualThreadGuard guard;
        private final AtomicLong rejectedQueries;

        DoqProtocolConnection(DnsServerHandler handler, ExecutorService executor,
                              InetSocketAddress client, PredictiveVirtualThreadGuard guard,
                              AtomicLong rejectedQueries) {
            this.handler = handler;
            this.executor = executor;
            this.client = client;
            this.guard = guard;
            this.rejectedQueries = rejectedQueries;
        }

        @Override
        public void acceptPeerInitiatedStream(QuicStream stream) {
            if (stream.isUnidirectional()) {
                // RFC 9250：DoQ 客户端只能发起双向流，单向流属协议错误，直接停止读取
                stream.abortReading(0);
                return;
            }
            if (guard != null) {
                try {
                    guard.executeTask(() -> handleStream(stream));
                } catch (RejectedExecutionException rejected) {
                    // DoQ 无法在未读取 query 的情况下构造 SERVFAIL；按 RFC 9250 §4.3 重置流，
                    // 客户端会收到明确的应用层拒绝而非静默超时。
                    logRejectionThrottled(rejected);
                    tryReset(stream);
                }
                return;
            }
            executor.execute(() -> handleStream(stream));
        }

        /**
         * 拒绝日志节流：无锁累计计数，每达到 {@value #REJECTED_LOG_INTERVAL} 次才同步写一条 WARN。
         * {@code incrementAndGet()} 返回值全局唯一，并发下也不会出现同阈值重复打印。
         */
        private void logRejectionThrottled(RejectedExecutionException rejected) {
            long total = rejectedQueries.incrementAndGet();
            if (total % REJECTED_LOG_INTERVAL == 0L) {
                System.err.println("[WARN] DoQ 预测性闸门已累计拒绝 " + total
                        + " 个请求，最后一次原因: " + rejected.getMessage());
            }
        }

        private void handleStream(QuicStream stream) {
            try {
                byte[] query = readQuery(stream);
                if (query == null) {
                    stream.abortReading(0);
                    return;
                }
                byte[] encoded = handler.process(query, client, "DoQ");
                if (encoded == null) {
                    stream.resetStream(DOQ_REQUEST_DROP);
                    return;
                }
                if (encoded.length == 0 || encoded.length > MAX_MESSAGE_LENGTH) {
                    stream.resetStream(DOQ_REQUEST_DROP);
                    return;
                }
                writeResponse(stream, encoded);
            } catch (IOException e) {
                // 连接或流已失效：尽力 reset，忽略二次失败
                tryReset(stream);
            }
        }

        /** 读取 2 字节大端长度前缀 + 裸 DNS 报文；非法长度或短读返回 null。 */
        private static byte[] readQuery(QuicStream stream) throws IOException {
            InputStream in = stream.getInputStream();
            int high = in.read();
            int low = in.read();
            if (high < 0 || low < 0) {
                return null;
            }
            int length = (high << 8) | low;
            if (length == 0 || length > MAX_MESSAGE_LENGTH) {
                return null;
            }
            byte[] payload = in.readNBytes(length);
            if (payload.length != length) {
                return null;
            }
            return payload;
        }

        /** 响应以 2 字节长度前缀写回同流，flush 后半关闭（FIN），客户端读完即得完整应答。 */
        private static void writeResponse(QuicStream stream, byte[] encoded) throws IOException {
            OutputStream out = stream.getOutputStream();
            int length = encoded.length;
            out.write((length >> 8) & 0xFF);
            out.write(length & 0xFF);
            out.write(encoded);
            out.flush();
            out.close();
        }

        private static void tryReset(QuicStream stream) {
            try {
                stream.resetStream(DOQ_REQUEST_DROP);
            } catch (RuntimeException ignored) {
                // 连接已彻底关闭时 reset 也会失败，忽略
            }
        }
    }
}