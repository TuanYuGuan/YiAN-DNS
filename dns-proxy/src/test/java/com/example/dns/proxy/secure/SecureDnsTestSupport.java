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

import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.proxy.DnsHandlerPipeline;
import com.example.dns.proxy.DnsServerHandler;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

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

    /**
     * 构造可阻塞的查询处理器：首个查询进入后占住 Guard 许可，直到测试释放 latch，
     * 用于验证“许可耗尽时拒绝且不创建额外虚拟线程”。
     */
    static DnsServerHandler newBlockingHandler(CountDownLatch entered, CountDownLatch release) {
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                null, null,
                request -> {
                    entered.countDown();
                    try {
                        release.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return CompletableFuture.completedFuture(
                            ResponseFactory.noerror(request.id(),
                                    ResponseFactory.a(request.normalizedQname(), 60, "1.2.3.4")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        return new DnsServerHandler(new DnsjavaCodec(), pipeline);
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

    /**
     * 用 BouncyCastle 生成「叶证书 + 中间 CA」两级链，用于验证服务端发送完整证书链。
     * 叶证书 SAN=dns:localhost，CA 自签且 basicConstraints=CA:TRUE。
     */
    static TlsMaterial generateChainedTlsMaterial(Path tempDir, String alias) throws Exception {
        BouncyCastleProvider provider = new BouncyCastleProvider();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair caKeyPair = generator.generateKeyPair();
        KeyPair leafKeyPair = generator.generateKeyPair();
        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 3_600_000L);
        Date notAfter = new Date(now + 86_400_000L);
        X500Name caName = new X500Name("CN=" + alias + " Test Root CA");

        JcaX509v3CertificateBuilder caBuilder = new JcaX509v3CertificateBuilder(
                caName, BigInteger.ONE, notBefore, notAfter, caName, caKeyPair.getPublic());
        caBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        caBuilder.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        X509Certificate caCertificate = new JcaX509CertificateConverter()
                .setProvider(provider)
                .getCertificate(caBuilder.build(new JcaContentSignerBuilder("SHA256withRSA")
                        .setProvider(provider).build(caKeyPair.getPrivate())));

        X500Name leafName = new X500Name("CN=localhost");
        JcaX509v3CertificateBuilder leafBuilder = new JcaX509v3CertificateBuilder(
                caName, BigInteger.TWO, notBefore, notAfter, leafName, leafKeyPair.getPublic());
        leafBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        leafBuilder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, "localhost")));
        X509Certificate leafCertificate = new JcaX509CertificateConverter()
                .setProvider(provider)
                .getCertificate(leafBuilder.build(new JcaContentSignerBuilder("SHA256withRSA")
                        .setProvider(provider).build(caKeyPair.getPrivate())));

        return new TlsMaterial(leafKeyPair.getPrivate(), List.of(leafCertificate, caCertificate));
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