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
     */
    public SSLContext createSslContext() {
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            keyStore.setKeyEntry(IN_MEMORY_KEY_ALIAS, privateKey, IN_MEMORY_PASSWORD,
                    certificateChain.toArray(X509Certificate[]::new));
            KeyManagerFactory keyManagerFactory =
                    KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyManagerFactory.init(keyStore, IN_MEMORY_PASSWORD);
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(keyManagerFactory.getKeyManagers(), null, null);
            return sslContext;
        } catch (Exception e) {
            throw new TlsMaterialException("构建 SSLContext 失败: " + e.getMessage(), e);
        }
    }
}