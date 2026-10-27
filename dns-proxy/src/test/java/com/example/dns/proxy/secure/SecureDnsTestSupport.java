package com.example.dns.proxy.secure;

import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.proxy.DnsHandlerPipeline;
import com.example.dns.proxy.DnsServerHandler;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** 安全传输协议（DoT/DoH/DoQ）测试共用工具：内存查询处理器、测试证书生成、空闲端口选取。 */
public final class SecureDnsTestSupport {

    private SecureDnsTestSupport() {
    }

    /** PEM 文件对（全链证书 + PKCS#8 私钥），供 TlsMaterialLoader 与集成测试使用。 */
    public record PemFiles(Path certFile, Path keyFile) {
    }

    /** 构造仅回固定 A 记录 1.2.3.4 的内存查询处理器（无过滤/无缓存/无上游）。 */
    static DnsServerHandler newFixedAResponseHandler() {
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                null, null,
                request -> CompletableFuture.completedFuture(
                        ResponseFactory.noerror(request.id(),
                                ResponseFactory.a(request.normalizedQname(), 60, "1.2.3.4"))),
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        return new DnsServerHandler(new DnsjavaCodec(), pipeline);
    }

    /** 构造 www.example.com. 的 A 查询报文。 */
    static Message buildQuery() {
        Record question = Record.newRecord(
                Name.fromConstantString("www.example.com."), Type.A, DClass.IN);
        return Message.newQuery(question);
    }

    /** keytool 生成单条 RSA 自签证书并组装为 TlsMaterial（PKCS#12 内存读取，不经 PEM 文件）。 */
    static TlsMaterial generateTlsMaterial(Path tempDir, String alias) throws Exception {
        return generateTlsMaterial(tempDir, alias, "CN=localhost", "SAN=ip:127.0.0.1,dns:localhost");
    }

    /** keytool 生成自定义 DN 与 SAN 的 RSA 自签证书并组装为 TlsMaterial。 */
    static TlsMaterial generateTlsMaterial(Path tempDir, String alias, String dname, String san)
            throws Exception {
        Path keyStorePath = tempDir.resolve(alias + "-" + System.nanoTime() + ".p12");
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        String keytool = Path.of(System.getProperty("java.home"), "bin",
                windows ? "keytool.exe" : "keytool").toString();
        Process process = new ProcessBuilder(keytool, "-genkeypair", "-alias", alias,
                        "-keyalg", "RSA", "-keysize", "2048", "-storetype", "PKCS12",
                        "-keystore", keyStorePath.toString(), "-storepass", "changeit",
                        "-keypass", "changeit", "-validity", "1", "-dname", dname,
                        "-ext", san)
                .redirectErrorStream(true)
                .start();
        int exit = process.waitFor();
        assertEquals(0, exit, "keytool 生成测试证书失败: "
                + new String(process.getInputStream().readAllBytes()));
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keyStorePath)) {
            keyStore.load(in, "changeit".toCharArray());
        }
        PrivateKey privateKey = (PrivateKey) keyStore.getKey(alias, "changeit".toCharArray());
        List<java.security.cert.X509Certificate> chain = Arrays.stream(
                        keyStore.getCertificateChain(alias))
                .map(java.security.cert.X509Certificate.class::cast)
                .toList();
        return new TlsMaterial(privateKey, chain);
    }

    /** 随机空闲端口。 */
    static int pickFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    static InetSocketAddress localhost(int port) {
        return new InetSocketAddress("127.0.0.1", port);
    }

    /** keytool 生成测试证书并落盘为 PEM 文件对（fullchain + PKCS#8 私钥）。 */
    public static PemFiles writePemFiles(Path tempDir, String alias) throws Exception {
        TlsMaterial material = generateTlsMaterial(tempDir, alias);
        String newline = "\n";
        StringBuilder certPem = new StringBuilder();
        for (java.security.cert.X509Certificate certificate : material.certificateChain()) {
            certPem.append("-----BEGIN CERTIFICATE-----").append(newline)
                    .append(Base64.getMimeEncoder(64, new byte[]{'\n'})
                            .encodeToString(certificate.getEncoded()))
                    .append(newline)
                    .append("-----END CERTIFICATE-----").append(newline);
        }
        Path certPath = tempDir.resolve(alias + "-fullchain.pem");
        Path keyPath = tempDir.resolve(alias + "-privkey.pem");
        Files.writeString(certPath, certPem.toString());
        Files.writeString(keyPath, "-----BEGIN PRIVATE KEY-----" + newline
                + Base64.getMimeEncoder(64, new byte[]{'\n'})
                        .encodeToString(material.privateKey().getEncoded())
                + newline + "-----END PRIVATE KEY-----" + newline);
        return new PemFiles(certPath, keyPath);
    }
}