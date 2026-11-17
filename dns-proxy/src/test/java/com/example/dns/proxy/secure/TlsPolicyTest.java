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

import io.netty.buffer.UnpooledByteBufAllocator;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLEngine;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

import static org.junit.jupiter.api.Assertions.assertTrue;

class TlsPolicyTest {

    @TempDir
    Path tempDir;

    @AfterEach
    void restore() {
        TlsSecurityPolicy.applyLegacyRsaCompat(false);
    }

    @Test
    void 默认上下文只下发现代套件() throws Exception {
        SslContext context = TlsPolicy.serverContext(
                tlsMaterial("policy-modern"), "TLSv1.2", false, null);
        SSLEngine engine = context.newEngine(UnpooledByteBufAllocator.DEFAULT);
        List<String> enabled = Arrays.asList(engine.getEnabledCipherSuites());
        List<String> protocols = Arrays.asList(engine.getEnabledProtocols());

        assertTrue(enabled.stream().noneMatch(suite -> suite.startsWith("TLS_RSA_")),
                "默认不得下发 TLS_RSA_*: " + enabled);
        assertTrue(enabled.contains("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), "应保留 ECDHE 套件");
        assertTrue(enabled.contains("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"), "应保留 ECDHE 套件");
        assertTrue(protocols.contains("TLSv1.2") && protocols.contains("TLSv1.3"),
                "应启用 TLSv1.2/1.3: " + protocols);
        assertTrue(protocols.stream().noneMatch(protocol ->
                        protocol.equals("SSLv3") || protocol.equals("TLSv1") || protocol.equals("TLSv1.1")),
                "必须封杀 SSLv3/TLSv1/TLSv1.1: " + protocols);
    }

    @Test
    void 兼容模式追加RSA套件且保留现代套件() throws Exception {
        SslContext context = TlsPolicy.serverContext(
                tlsMaterial("policy-legacy"), "TLSv1.2", true, null);
        List<String> enabled = enabledSuites(context);

        assertTrue(enabled.contains("TLS_RSA_WITH_AES_128_GCM_SHA256"),
                "兼容模式应下发 RSA 密钥交换套件: " + enabled);
        assertTrue(enabled.contains("TLS_RSA_WITH_AES_256_GCM_SHA384"),
                "兼容模式应下发 RSA 密钥交换套件: " + enabled);
        assertTrue(enabled.contains("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), "仍应保留现代套件");
        assertTrue(enabled.stream().noneMatch(suite -> suite.contains("3DES") || suite.contains("RC4")),
                "兼容模式不得下发 3DES/RC4: " + enabled);
    }

    @Test
    void 服务端关闭会话缓存复用并限制握手关闭超时() throws Exception {
        SslContext context = TlsPolicy.serverContext(
                tlsMaterial("policy-session"), "TLSv1.2", false, null);
        SslHandler handler = TlsPolicy.newServerHandler(
                context, UnpooledByteBufAllocator.DEFAULT, "test");

        assertEquals(1, context.sessionContext().getSessionCacheSize(),
                "会话缓存必须限制为最小 1 条（Netty/JDK 的 0 表示默认/无限制）");
        assertEquals(1, context.sessionContext().getSessionTimeout(),
                "会话缓存必须 1 秒过期（JDK 的 0 表示永不过期）");
        assertEquals("false", System.getProperty("jdk.tls.server.enableSessionTicketExtension"),
                "必须关闭 TLS1.3 session ticket 签发");
        assertEquals(TlsPolicy.HANDSHAKE_TIMEOUT_MS, handler.getHandshakeTimeoutMillis());
        assertEquals(TlsPolicy.CLOSE_NOTIFY_FLUSH_TIMEOUT_MS,
                handler.getCloseNotifyFlushTimeoutMillis(),
                "close_notify 发送必须有上限，避免关停阶段等待对端卡死");
        assertEquals(TlsPolicy.CLOSE_NOTIFY_READ_TIMEOUT_MS,
                handler.getCloseNotifyReadTimeoutMillis(),
                "close_notify 读取必须有上限，避免 10 秒握手超时后关闭路径死等");
    }

    @Test
    void serverHandlerUsesHardenedTimeouts() throws Exception {
        SslContext context = TlsPolicy.serverContext(
                tlsMaterial("hardening"), "TLSv1.2", false, null);
        SslHandler handler = TlsPolicy.newServerHandler(
                context, UnpooledByteBufAllocator.DEFAULT, "DoT");

        assertEquals(30_000L, handler.getHandshakeTimeoutMillis(), "握手超时应延长到 30s");
        assertEquals(5_000L, handler.getCloseNotifyFlushTimeoutMillis(), "close_notify 写超时应为 5s");
        assertEquals(0L, handler.getCloseNotifyReadTimeoutMillis(), "不得等待对端 close_notify（关闭半关闭）");
    }

    private TlsMaterial tlsMaterial(String alias) throws Exception {
        return SecureDnsTestSupport.generateTlsMaterial(tempDir, alias);
    }

    private static List<String> enabledSuites(SslContext context) {
        SSLEngine engine = context.newEngine(UnpooledByteBufAllocator.DEFAULT);
        return Arrays.asList(engine.getEnabledCipherSuites());
    }
}