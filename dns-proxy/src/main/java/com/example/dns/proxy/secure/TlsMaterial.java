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

import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * TLS 材料：已配对校验的私钥与证书链（leaf 在前，全链向后）。
 * 提供内存 PKCS12 KeyStore → KeyManagerFactory → JDK SSLContext 构建，
 * 供 DoT/DoH 服务端使用（纯 Java，不依赖 tcnative/BoringSSL）。
 */
public record TlsMaterial(PrivateKey privateKey, List<X509Certificate> certificateChain) {

    private static final String IN_MEMORY_KEY_ALIAS = "dns-gateway";
    private static final char[] IN_MEMORY_PASSWORD = "dns-gateway-inmemory".toCharArray();
    private static final int SAN_TYPE_DNS = 2;

    public TlsMaterial {
        Objects.requireNonNull(privateKey, "privateKey");
        Objects.requireNonNull(certificateChain, "certificateChain");
        if (certificateChain.isEmpty()) {
            throw new IllegalArgumentException("certificateChain 不能为空");
        }
        certificateChain = List.copyOf(certificateChain);
    }

    public X509Certificate leafCertificate() {
        return certificateChain.get(0);
    }

    /**
     * 判断叶证书是否覆盖指定对外服务域名：优先比对 SAN dNSName
     * （RFC 6125 简化匹配，支持单级通配符 *.example.com），无 SAN 时回退 CN。
     */
    public boolean coversHostname(String hostname) {
        return coversHostname(leafCertificate(), hostname);
    }

    /** 叶证书覆盖的全部 dNSName（含通配符形式），用于启动失败时提示实际域名。 */
    public List<String> coveredDnsNames() {
        return coveredDnsNames(leafCertificate());
    }

    static boolean coversHostname(X509Certificate certificate, String hostname) {
        String host = hostname.toLowerCase(Locale.ROOT);
        for (String dnsName : coveredDnsNames(certificate)) {
            if (matchesDnsName(dnsName, host)) {
                return true;
            }
        }
        return false;
    }

    static List<String> coveredDnsNames(X509Certificate certificate) {
        List<String> names = new ArrayList<>();
        try {
            Collection<List<?>> sans = certificate.getSubjectAlternativeNames();
            if (sans != null) {
                for (List<?> san : sans) {
                    if (san.size() >= 2 && san.get(0) instanceof Integer type && type == SAN_TYPE_DNS) {
                        names.add(stripTrailingDot(String.valueOf(san.get(1)).toLowerCase(Locale.ROOT)));
                    }
                }
            }
        } catch (CertificateParsingException e) {
            throw new TlsMaterialException("解析证书 SAN 失败: " + e.getMessage(), e);
        }
        if (names.isEmpty()) {
            String cn = extractCommonName(certificate);
            if (cn != null && !cn.isBlank()) {
                names.add(stripTrailingDot(cn.toLowerCase(Locale.ROOT)));
            }
        }
        return List.copyOf(names);
    }

    private static String stripTrailingDot(String name) {
        return name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
    }

    private static boolean matchesDnsName(String pattern, String host) {
        if (pattern.startsWith("*.")) {
            String suffix = pattern.substring(1);
            if (!host.endsWith(suffix) || host.length() <= suffix.length()) {
                return false;
            }
            String wildcardPart = host.substring(0, host.length() - suffix.length());
            return !wildcardPart.isEmpty() && !wildcardPart.contains(".");
        }
        return pattern.equals(host);
    }

    private static String extractCommonName(X509Certificate certificate) {
        try {
            X500Name subject = new X500Name(certificate.getSubjectX500Principal().getName());
            for (RDN rdn : subject.getRDNs(BCStyle.CN)) {
                if (rdn.size() > 0) {
                    return IETFUtils.valueToString(rdn.getFirst().getValue());
                }
            }
        } catch (IllegalArgumentException e) {
            return null;
        }
        return null;
    }

    /**
     * 构建 JDK 原生 SSLContext：以本材料构造内存 PKCS12 KeyStore，
     * 初始化 KeyManagerFactory 后交给 SSLContext（仅存于内存，无落盘）。
     * 协议仅覆盖 TLSv1.2/TLSv1.3，不修改 JDK 禁用列表。
     */
    public SSLContext createSslContext() {
        return createSslContext(TlsPolicy.TLS_1_2);
    }

    public SSLContext createSslContext(String minVersion) {
        try {
            KeyManagerFactory keyManagerFactory = keyManagerFactory();
            String contextProtocol = TlsPolicy.TLS_1_3.equals(TlsPolicy.normalize(minVersion))
                    ? TlsPolicy.TLS_1_3 : "TLS";
            SSLContext sslContext = SSLContext.getInstance(contextProtocol);
            sslContext.init(keyManagerFactory.getKeyManagers(), null, null);
            return sslContext;
        } catch (Exception e) {
            throw new TlsMaterialException("构建 SSLContext 失败: " + e.getMessage(), e);
        }
    }

    /**
     * 显式构建 KeyManagerFactory：把「叶证书 + 全部中间证书」按原顺序写入同一个密钥条目。
     * 服务端使用该 KeyManager 时才会在握手中发送完整证书链；
     * 仅配置叶证书（无中间证书）时客户端通常会报链不完整。
     */
    public KeyManagerFactory keyManagerFactory() {
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            keyStore.setKeyEntry(IN_MEMORY_KEY_ALIAS, privateKey, IN_MEMORY_PASSWORD,
                    certificateChain.toArray(X509Certificate[]::new));
            KeyManagerFactory keyManagerFactory =
                    KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyManagerFactory.init(keyStore, IN_MEMORY_PASSWORD);
            return keyManagerFactory;
        } catch (Exception e) {
            throw new TlsMaterialException("构建 KeyManagerFactory 失败（证书链/私钥不可用）: "
                    + e.getMessage(), e);
        }
    }
}