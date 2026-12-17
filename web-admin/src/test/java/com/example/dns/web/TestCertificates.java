/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 测试专用自签名证书生成器：用 JDK keytool 生成 PKCS#12，再导出
 * X.509 证书链 PEM + PKCS#8 私钥 PEM（仅供 Web TLS 测试）。
 */
public final class TestCertificates {

    public record PemFiles(Path certFile, Path keyFile) {
    }

    private TestCertificates() {
    }

    public static PemFiles generate(Path dir) throws Exception {
        Path p12 = dir.resolve("test.p12");
        boolean windows = System.getProperty("os.name", "").toLowerCase().contains("win");
        Path keytool = Path.of(System.getProperty("java.home"), "bin",
                windows ? "keytool.exe" : "keytool");
        Process process = new ProcessBuilder(keytool.toString(),
                "-genkeypair", "-alias", "test", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "2", "-dname", "CN=localhost",
                "-ext", "SAN=ip:127.0.0.1,dns:localhost",
                "-storetype", "PKCS12", "-keystore", p12.toString(),
                "-storepass", "changeit", "-keypass", "changeit", "-noprompt")
                .redirectErrorStream(true)
                .start();
        String output = new String(process.getInputStream().readAllBytes(),
                StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), "keytool 生成测试证书失败: " + output);

        char[] password = "changeit".toCharArray();
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(p12)) {
            keyStore.load(in, password);
        }
        Certificate[] chain = keyStore.getCertificateChain("test");
        PrivateKey privateKey = (PrivateKey) keyStore.getKey("test", password);

        Path certFile = dir.resolve("cert.pem");
        Path keyFile = dir.resolve("key.pem");
        StringBuilder certPem = new StringBuilder();
        for (Certificate certificate : chain) {
            certPem.append("-----BEGIN CERTIFICATE-----\n");
            certPem.append(Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                    .encodeToString(certificate.getEncoded()));
            certPem.append("\n-----END CERTIFICATE-----\n");
        }
        Files.writeString(certFile, certPem.toString(), StandardCharsets.US_ASCII);
        String keyPem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(privateKey.getEncoded())
                + "\n-----END PRIVATE KEY-----\n";
        Files.writeString(keyFile, keyPem, StandardCharsets.US_ASCII);
        return new PemFiles(certFile, keyFile);
    }
}