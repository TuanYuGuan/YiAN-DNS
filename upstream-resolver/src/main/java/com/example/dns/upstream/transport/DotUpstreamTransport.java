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

package com.example.dns.upstream.transport;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;

/**
 * DoT 上游（RFC 7858）：TLS 握手 + 两字节长度前缀 framing。
 * tlsServerName 用于 SNI 与证书主机名校验（IP 字面量地址必须配置）；缺省用 address。
 */
public final class DotUpstreamTransport extends AbstractStreamUpstreamTransport {

    private static final SSLSocketFactory FACTORY = createFactory();

    private final String tlsServerName;

    public DotUpstreamTransport(InetSocketAddress server, String tlsServerName) {
        super(server);
        this.tlsServerName = (tlsServerName == null || tlsServerName.isBlank())
                ? server.getHostString() : tlsServerName;
    }

    private static SSLSocketFactory createFactory() {
        try {
            return SSLContext.getDefault().getSocketFactory();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @Override
    protected Socket connect(int connectTimeoutMs, int readTimeoutMs) throws IOException {
        Socket plain = new Socket();
        try {
            plain.connect(server(), connectTimeoutMs);
            SSLSocket ssl = (SSLSocket) FACTORY.createSocket(
                    plain, tlsServerName, server().getPort(), true);
            if (!isIpLiteral(tlsServerName)) {
                SSLParameters params = ssl.getSSLParameters();
                params.setServerNames(List.of(new SNIHostName(tlsServerName)));
                ssl.setSSLParameters(params);
            }
            ssl.setSoTimeout(readTimeoutMs);
            ssl.startHandshake();
            return ssl;
        } catch (IOException e) {
            plain.close();
            throw e;
        } catch (RuntimeException e) {
            plain.close();
            throw e;
        }
    }

    private static boolean isIpLiteral(String host) {
        if (host.indexOf(':') >= 0) {
            return true;
        }
        return host.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    }
}