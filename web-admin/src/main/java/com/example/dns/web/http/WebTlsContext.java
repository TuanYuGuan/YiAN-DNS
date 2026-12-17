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

package com.example.dns.web.http;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * Web 管理面 PEM → SSLContext 最小化构建工具（仅用于 {@code HttpsServer}）。
 *
 * <p><b>与 DNS 数据面完全隔离：</b>本类不读写、不复用 DoT/DoH/DoQ 的
 * {@code TlsMaterial}，不改变其证书加载行为；仅服务 Web 管理面等保二级 A4。</p>
 *
 * <p><b>支持的 PEM：</b>X.509 证书链（可多个 {@code BEGIN CERTIFICATE} 块，leaf 在前）
 * + PKCS#8 未加密私钥（{@code BEGIN PRIVATE KEY}）。PKCS#1
 * （{@code BEGIN RSA PRIVATE KEY}）需先用
 * {@code openssl pkcs8 -topk8 -nocrypt} 转换。</p>
 *
 * <p><b>安全红线：</b>错误信息只包含文件路径与固定原因类别，绝不回显私钥内容；
 * 异常不携带 PEM 原文，也不打印底层异常 message（可能包含敏感片段）。</p>
 */
public final class WebTlsContext {

    private WebTlsContext() {
    }

    /**
     * 加载证书与私钥并构建 TLS SSLContext。
     *
     * @param certFile 证书 PEM（X.509，支持证书链）
     * @param keyFile  私钥 PEM（PKCS#8，未加密）
     * @return 已初始化的 SSLContext（服务端 KeyManager）
     * @throws TlsConfigException 文件缺失/格式错误（消息已脱敏）
     */
    public static SSLContext create(Path certFile, Path keyFile) {
        X509Certificate[] chain = readCertificates(certFile);
        PrivateKey privateKey = readPrivateKey(keyFile);
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            char[] password = new char[0];
            keyStore.setKeyEntry("web-admin", privateKey, password, chain);
            KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(
                    KeyManagerFactory.getDefaultAlgorithm());
            keyManagerFactory.init(keyStore, password);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keyManagerFactory.getKeyManagers(), null, new SecureRandom());
            return context;
        } catch (Exception e) {
            throw new TlsConfigException("管理面 TLS 初始化失败（证书链或私钥不可用）: "
                    + certFile + " / " + keyFile);
        }
    }

    private static X509Certificate[] readCertificates(Path certFile) {
        byte[] content = readFile(certFile, "证书");
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            List<X509Certificate> certificates = new ArrayList<>();
            int index = 0;
            while (true) {
                int begin = contentIndexOf(content, "-----BEGIN CERTIFICATE-----", index);
                if (begin < 0) {
                    break;
                }
                int end = contentIndexOf(content, "-----END CERTIFICATE-----", begin);
                if (end < 0) {
                    throw new TlsConfigException("证书 PEM 块不完整: " + certFile);
                }
                String body = new String(content, begin,
                        end - begin + "-----END CERTIFICATE-----".length(),
                        StandardCharsets.US_ASCII);
                certificates.add((X509Certificate) factory.generateCertificate(
                        new ByteArrayInputStream(body.getBytes(StandardCharsets.US_ASCII))));
                index = end + "-----END CERTIFICATE-----".length();
            }
            if (certificates.isEmpty()) {
                throw new TlsConfigException("证书文件不含 X.509 CERTIFICATE 块: " + certFile);
            }
            return certificates.toArray(X509Certificate[]::new);
        } catch (TlsConfigException e) {
            throw e;
        } catch (Exception e) {
            throw new TlsConfigException("证书格式无效（需要 X.509 PEM）: " + certFile);
        }
    }

    private static PrivateKey readPrivateKey(Path keyFile) {
        byte[] content = readFile(keyFile, "私钥");
        if (contentIndexOf(content, "-----BEGIN RSA PRIVATE KEY-----", 0) >= 0
                || contentIndexOf(content, "-----BEGIN EC PRIVATE KEY-----", 0) >= 0) {
            throw new TlsConfigException("私钥必须为 PKCS#8 未加密 PEM（BEGIN PRIVATE KEY）；"
                    + "请用 openssl pkcs8 -topk8 -nocrypt 转换: " + keyFile);
        }
        byte[] keyBytes = decodePemBlock(content, "PRIVATE KEY", keyFile);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(keyBytes);
        for (String algorithm : new String[]{"RSA", "EC", "Ed25519"}) {
            try {
                return KeyFactory.getInstance(algorithm).generatePrivate(keySpec);
            } catch (Exception ignored) {
                // 尝试下一种算法；全部失败时统一报固定错误（不回显底层原因）
            }
        }
        throw new TlsConfigException("私钥格式无效（需要 PKCS#8 PEM）: " + keyFile);
    }

    private static byte[] readFile(Path file, String kind) {
        try {
            if (file == null || !Files.isRegularFile(file) || !Files.isReadable(file)) {
                throw new TlsConfigException(kind + "文件不存在或不可读: " + file);
            }
            return Files.readAllBytes(file);
        } catch (TlsConfigException e) {
            throw e;
        } catch (IOException e) {
            throw new TlsConfigException(kind + "文件读取失败（权限或路径错误）: " + file);
        }
    }

    /** 提取单个 PEM 块并 Base64 解码（缺失/解码失败均返回固定脱敏错误）。 */
    private static byte[] decodePemBlock(byte[] content, String type, Path file) {
        String beginMarker = "-----BEGIN " + type + "-----";
        String endMarker = "-----END " + type + "-----";
        int begin = contentIndexOf(content, beginMarker, 0);
        int end = begin < 0 ? -1 : contentIndexOf(content, endMarker, begin);
        if (begin < 0 || end < 0) {
            throw new TlsConfigException("私钥 PEM 块缺失（需要 BEGIN PRIVATE KEY）: " + file);
        }
        String base64 = new String(content, begin + beginMarker.length(),
                end - begin - beginMarker.length(), StandardCharsets.US_ASCII)
                .replaceAll("\\s", "");
        try {
            return Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException e) {
            throw new TlsConfigException("私钥 Base64 编码无效: " + file);
        }
    }

    private static int contentIndexOf(byte[] content, String needle, int fromIndex) {
        byte[] pattern = needle.getBytes(StandardCharsets.US_ASCII);
        outer:
        for (int i = Math.max(0, fromIndex); i <= content.length - pattern.length; i++) {
            for (int j = 0; j < pattern.length; j++) {
                if (content[i + j] != pattern[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    /** 管理面 TLS 配置异常（消息已脱敏，可直接写启动日志/返回前端）。 */
    public static final class TlsConfigException extends RuntimeException {
        public TlsConfigException(String message) {
            super(message);
        }
    }
}