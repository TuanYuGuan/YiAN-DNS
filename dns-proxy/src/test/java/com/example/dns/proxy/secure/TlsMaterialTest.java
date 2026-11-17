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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509TrustManager;
import java.nio.file.Path;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TlsMaterialTest {

    @TempDir
    Path tempDir;

    @Test
    void coversHostnameMatchesSanDnsNameCaseInsensitive() throws Exception {
        TlsMaterial material = SecureDnsTestSupport.generateTlsMaterial(tempDir, "san-match");
        assertTrue(material.coversHostname("localhost"));
        assertTrue(material.coversHostname("LOCALHOST"));
        assertFalse(material.coversHostname("dns.example.com"));
        assertFalse(material.coversHostname("example.com"));
        assertFalse(material.coversHostname("localhost.localdomain"));
    }

    @Test
    void coveredDnsNamesListsSanEntriesWithoutIp() throws Exception {
        TlsMaterial material = SecureDnsTestSupport.generateTlsMaterial(tempDir, "san-list");
        assertEquals(List.of("localhost"), material.coveredDnsNames(), "仅列 dNSName，不含 ip SAN");
    }

    @Test
    void coversHostnameSupportsSingleLevelWildcard() throws Exception {
        TlsMaterial material = SecureDnsTestSupport.generateTlsMaterial(tempDir, "wildcard",
                "CN=*.example.com", "SAN=dns:*.example.com");
        assertTrue(material.coversHostname("a.example.com"));
        assertTrue(material.coversHostname("A.Example.COM"));
        assertFalse(material.coversHostname("example.com"), "通配符不覆盖裸域");
        assertFalse(material.coversHostname("a.b.example.com"), "通配符仅匹配一级子域");
        assertEquals(List.of("*.example.com"), material.coveredDnsNames());
    }

    @Test
    void coversHostnameFallsBackToCnWhenNoDnsSan() throws Exception {
        TlsMaterial material = SecureDnsTestSupport.generateTlsMaterial(tempDir, "cn-only",
                "CN=dns.example.com", "SAN=ip:127.0.0.1");
        assertTrue(material.coversHostname("dns.example.com"), "无 dNSName 时回退 CN");
        assertFalse(material.coversHostname("localhost"));
        assertEquals(List.of("dns.example.com"), material.coveredDnsNames());
    }

    @Test
    void keyManagerFactoryKeepsFullCertificateChainForTlsHandshake() throws Exception {
        TlsMaterial material = SecureDnsTestSupport.generateChainedTlsMaterial(tempDir, "chain");
        KeyManagerFactory keyManagerFactory = material.keyManagerFactory();
        X509KeyManager keyManager = Arrays.stream(keyManagerFactory.getKeyManagers())
                .filter(X509KeyManager.class::isInstance)
                .map(X509KeyManager.class::cast)
                .findFirst()
                .orElseThrow();
        String alias = keyManager.chooseServerAlias("RSA", null, null);
        assertNotNull(alias, "应能为 RSA 私钥选择服务端证书别名");
        Certificate[] chain = keyManager.getCertificateChain(alias);
        assertNotNull(chain);
        assertEquals(2, chain.length, "KeyManager 必须保留叶证书 + 中间证书的完整链");
        assertEquals(material.leafCertificate(), chain[0], "叶证书必须排在链首");
        assertTrue(material.certificateChain().size() >= 2);
    }

    @Test
    void dotServerPresentsFullCertificateChainToClient() throws Exception {
        TlsMaterial material = SecureDnsTestSupport.generateChainedTlsMaterial(tempDir, "dot-chain");
        int port = SecureDnsTestSupport.pickFreePort();
        DoTServer server = new DoTServer(SecureDnsTestSupport.localhost(port),
                SecureDnsTestSupport.newFixedAResponseHandler(), material, 5, null);
        server.start();
        try {
            AtomicReference<X509Certificate[]> presented = new AtomicReference<>();
            SSLContext clientContext = SSLContext.getInstance("TLS");
            clientContext.init(null, new TrustManager[]{new X509TrustManager() {
                @Override
                public void checkClientTrusted(X509Certificate[] chain, String authType) {
                }

                @Override
                public void checkServerTrusted(X509Certificate[] chain, String authType) {
                    presented.set(chain);
                }

                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }}, null);
            try (SSLSocket socket = (SSLSocket) clientContext.getSocketFactory()
                    .createSocket("127.0.0.1", port)) {
                socket.setSoTimeout(5_000);
                socket.startHandshake();
                Certificate[] peer = socket.getSession().getPeerCertificates();
                assertEquals(2, peer.length, "服务端必须发送叶证书 + 中间证书");
                assertNotNull(presented.get(), "客户端 TrustManager 应收到证书链");
                assertEquals(2, presented.get().length);
            }
        } finally {
            server.stop();
        }
    }
}