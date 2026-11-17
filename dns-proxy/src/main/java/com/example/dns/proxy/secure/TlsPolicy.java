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

import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.IdentityCipherSuiteFilter;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.ssl.SslProvider;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLEngine;

import java.util.ArrayList;
import java.util.List;

/**
 * 统一 TLS 策略：显式声明 TLSv1.2 / TLSv1.3。
 * 默认只下发现代 ECDHE/AEAD 套件，不修改 JDK 安全属性；
 * 仅当 legacyRsaCompat=true 时，额外下发 TLS_RSA_* 套件并放宽
 * {@code jdk.tls.disabledAlgorithms}（SSLv3/TLSv1/TLSv1.1 始终封杀）。
 * 全程使用 JDK SSLProvider，无 native 依赖。
 */
public final class TlsPolicy {

    public static final String TLS_1_2 = "TLSv1.2";
    public static final String TLS_1_3 = "TLSv1.3";

    /** 握手超时：移动端/弱网握手较慢，延长到 30s 再关闭，避免正常握手被误判超时。 */
    public static final long HANDSHAKE_TIMEOUT_MS = 30_000L;

    /** close_notify 发送上限 5s、等待对端 close_notify 上限 0（不做半关闭等待），避免对端不回执时 RST。 */
    public static final long CLOSE_NOTIFY_FLUSH_TIMEOUT_MS = 5_000L;
    public static final long CLOSE_NOTIFY_READ_TIMEOUT_MS = 0L;

    static {
        // JDK 服务端默认签发 TLS1.3 session ticket（无 per-SSLContext 关闭 API）。
        // 该属性只影响本 JVM 的 TLS 服务端且需在首个 SSLSessionContext 创建前设置，
        // 与 TLS 算法禁用列表无关，不会放宽任何协议/套件限制。
        System.setProperty("jdk.tls.server.enableSessionTicketExtension", "false");
    }

    private static final List<String> SUPPORTED_VERSIONS = List.of(TLS_1_2, TLS_1_3);

    /**
     * 现代安全套件：TLS 1.3 三套 AEAD + TLS 1.2 的 ECDHE 前向保密套件。
     * 全部为 JDK 21+ 默认启用、未进入禁用列表的算法；运行环境不支持的条目会被安全过滤。
     */
    private static final List<String> MODERN_CIPHER_SUITES = List.of(
            "TLS_AES_256_GCM_SHA384",
            "TLS_AES_128_GCM_SHA256",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256");

    /**
     * 兼容老旧客户端时追加的 RSA 密钥交换套件（无前向保密，仅 AES、不含 3DES/RC4）。
     * 仅在 legacyRsaCompat=true 且最低版本为 TLSv1.2 时才会被协商。
     */
    private static final List<String> LEGACY_RSA_CIPHER_SUITES = List.of(
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_RSA_WITH_AES_256_CBC_SHA256",
            "TLS_RSA_WITH_AES_128_CBC_SHA256",
            "TLS_RSA_WITH_AES_256_CBC_SHA",
            "TLS_RSA_WITH_AES_128_CBC_SHA");

    private TlsPolicy() {
    }

    public static List<String> supportedVersions() {
        return SUPPORTED_VERSIONS;
    }

    /** 规范化最低版本：仅接受 TLSv1.2 / TLSv1.3，其余（含 TLSv1/TLSv1.1）一律回退 TLSv1.2。 */
    public static String normalize(String minVersion) {
        String value = minVersion == null ? "" : minVersion.trim();
        for (String version : SUPPORTED_VERSIONS) {
            if (version.equalsIgnoreCase(value)) {
                return version;
            }
        }
        return TLS_1_2;
    }

    /** 从最低版本到 TLSv1.3 的协议数组。 */
    public static String[] protocols(String minVersion) {
        String normalized = normalize(minVersion);
        int index = SUPPORTED_VERSIONS.indexOf(normalized);
        return SUPPORTED_VERSIONS.subList(Math.max(0, index), SUPPORTED_VERSIONS.size())
                .toArray(String[]::new);
    }

    public static List<String> cipherSuites() {
        return MODERN_CIPHER_SUITES;
    }

    /** 兼容模式下返回现代套件 + TLS_RSA_* 子集。 */
    public static List<String> cipherSuites(boolean legacyRsaCompat) {
        if (!legacyRsaCompat) {
            return MODERN_CIPHER_SUITES;
        }
        List<String> suites = new ArrayList<>(MODERN_CIPHER_SUITES);
        suites.addAll(LEGACY_RSA_CIPHER_SUITES);
        return List.copyOf(suites);
    }

    /**
     * 构建 JDK 提供者的服务端 SslContext（纯 Java，无 native 依赖）。
     * ALPN 配置为 null 时显式禁用应用层协议协商（DoT）；DoH 传入 h2 / http/1.1。
     */
    public static SslContext serverContext(TlsMaterial material, String minVersion,
                                           ApplicationProtocolConfig applicationProtocol) {
        return serverContext(material, minVersion, false, applicationProtocol);
    }

    public static SslContext serverContext(TlsMaterial material, String minVersion,
                                           boolean legacyRsaCompat,
                                           ApplicationProtocolConfig applicationProtocol) {
        return build(material, protocols(minVersion), legacyRsaCompat, applicationProtocol);
    }

    /** 仅启用 TLSv1.2（DoT 固定纯 TLS1.2 使用），不包含 TLSv1.3。 */
    public static SslContext tls12OnlyContext(TlsMaterial material, boolean legacyRsaCompat,
                                              ApplicationProtocolConfig applicationProtocol) {
        return build(material, new String[]{TLS_1_2}, legacyRsaCompat, applicationProtocol);
    }

    private static SslContext build(TlsMaterial material, String[] protocols,
                                    boolean legacyRsaCompat,
                                    ApplicationProtocolConfig applicationProtocol) {
        TlsSecurityPolicy.applyLegacyRsaCompat(legacyRsaCompat);

        // 不做任何 SNI 校验：不注册 SNIMatcher/SniHandler，也不设置 trustManager 校验客户端证书。
        // 唯一证书条目对任意 SNI（通配符域、未知域名、空 SNI）一律下发，
        // 绝不因 SNI 与证书不匹配返回空别名或抛出底层异常。
        KeyManagerFactory keyManagerFactory = material.keyManagerFactory();
        SslContextBuilder builder = SslContextBuilder.forServer(keyManagerFactory)
                .sslProvider(SslProvider.JDK)
                .protocols(protocols)
                .ciphers(cipherSuites(legacyRsaCompat), IdentityCipherSuiteFilter.INSTANCE)
                // 彻底关闭 TLS 会话缓存/复用：
                // Netty 的 0 表示"使用默认值"，JDK 的 0 表示"无限制"，故取最小值 1（1 条 / 1 秒）；
                // TLS1.3 session ticket 已在类初始化时通过 jdk.tls.server.enableSessionTicketExtension 关闭。
                .sessionCacheSize(1)
                .sessionTimeout(1)
                // 未指定应用层协议时彻底禁用 ALPN（DoT 不协商任何应用层协议，也不回应客户端 ALPN 扩展）
                .applicationProtocolConfig(applicationProtocol == null
                        ? ApplicationProtocolConfig.DISABLED : applicationProtocol);
        try {
            return builder.build();
        } catch (Exception e) {
            throw new TlsMaterialException("构建 TLS 上下文失败（请检查证书与私钥）: "
                    + e.getMessage(), e);
        }
    }

    /**
     * 创建服务端 SslHandler：显式关闭 close_notify 半关闭等待（write 超时 5s、read 超时 0），
     * 握手超时延长到 30s，避免弱网/安卓客户端握手或关闭阶段被过早终止、对端收到 RST。
     */
    public static SslHandler newServerHandler(SslContext sslContext, ByteBufAllocator alloc,
                                              String transport) {
        SSLEngine engine = sslContext.newEngine(alloc);
        engine.setUseClientMode(false);
        return configureServerHandler(new SslHandler(engine), transport);
    }

    /** 对已创建的 SslHandler 应用统一超时策略（DoH 需要先安装 ALPN selector）。 */
    public static SslHandler configureServerHandler(SslHandler sslHandler, String transport) {
        sslHandler.setHandshakeTimeoutMillis(HANDSHAKE_TIMEOUT_MS);
        sslHandler.setCloseNotifyFlushTimeoutMillis(CLOSE_NOTIFY_FLUSH_TIMEOUT_MS);
        // 0 = 不等待对端 close_notify，即关闭半关闭等待，防止对端不回执时写控制帧失败并触发 RST
        sslHandler.setCloseNotifyReadTimeoutMillis(CLOSE_NOTIFY_READ_TIMEOUT_MS);
        return sslHandler;
    }
}