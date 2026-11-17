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

import com.example.dns.proxy.DnsGatewayApplication;
import net.luminis.quic.QuicClientConnection;
import net.luminis.quic.QuicStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.Message;
import org.xbill.DNS.Section;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Timeout(30)
class DoQServerTest {

    @TempDir
    Path tempDir;

    @Test
    void answersQueryOverQuic() throws Exception {
        DoQServer server = new DoQServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        try {
            server.start();
            assertTrue(server.isRunning());
            assertEquals("DoQ", server.protocol());
            QuicClientConnection client = connectClient(server);
            try {
                Message response = doQuery(client, SecureDnsTestSupport.buildQuery());
                assertEquals(0, response.getHeader().getRcode(), "应为 NOERROR");
                assertEquals(1, response.getSection(Section.ANSWER).size(), "应含 1 条答案");
                assertEquals("1.2.3.4", response.getSection(Section.ANSWER).get(0).rdataToString());
            } finally {
                client.close();
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void supportsMultipleQueriesOnOneConnection() throws Exception {
        DoQServer server = new DoQServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        try {
            server.start();
            QuicClientConnection client = connectClient(server);
            try {
                for (int i = 0; i < 3; i++) {
                    Message request = SecureDnsTestSupport.buildQuery();
                    Message response = doQuery(client, request);
                    assertEquals(0, response.getHeader().getRcode());
                    assertEquals(request.getHeader().getID(), response.getHeader().getID(),
                            "响应应匹配请求 ID");
                }
            } finally {
                client.close();
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void zeroLengthMessageResetsStream() throws Exception {
        DoQServer server = new DoQServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        try {
            server.start();
            QuicClientConnection client = connectClient(server);
            try {
                QuicStream stream = client.createStream(true);
                OutputStream out = stream.getOutputStream();
                out.write(0);
                out.write(0);
                out.flush();
                out.close();
                InputStream in = stream.getInputStream();
                boolean closed;
                try {
                    closed = in.read() == -1;
                } catch (IOException expected) {
                    closed = true;
                }
                assertTrue(closed, "零长度消息应导致服务端终止该流");
            } finally {
                client.close();
            }
        } finally {
            server.stop();
        }
    }

    @Test
    void portInUseFailsFast() throws Exception {
        int port = SecureDnsTestSupport.pickFreePort();
        try (DatagramSocket occupied = new DatagramSocket(port)) {
            DoQServer server = new DoQServer(SecureDnsTestSupport.localhost(port),
                    SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
            assertThrows(DnsGatewayApplication.PortInUseException.class, server::start);
            server.stop();
        }
    }

    @Test
    void stopIsIdempotentAndReleasesPort() throws Exception {
        DoQServer server = new DoQServer(SecureDnsTestSupport.localhost(0),
                SecureDnsTestSupport.newFixedAResponseHandler(), tlsMaterial());
        server.start();
        int port = server.localAddress().getPort();
        server.stop();
        server.stop();
        // 端口可重绑且测试进程存活，即证明 stop 未触发 Kwik 内部 System.exit(9)
        try (DatagramSocket rebound = new DatagramSocket(port)) {
            assertEquals(port, rebound.getLocalPort());
        }
    }

    private TlsMaterial tlsMaterial() throws Exception {
        return SecureDnsTestSupport.generateTlsMaterial(tempDir, "doq-test");
    }

    private static QuicClientConnection connectClient(DoQServer server) throws Exception {
        InetSocketAddress address = server.localAddress();
        QuicClientConnection client = QuicClientConnection.newBuilder()
                .uri(URI.create("https://127.0.0.1:" + address.getPort()))
                .applicationProtocol("doq")
                .noServerCertificateCheck()
                .connectTimeout(Duration.ofSeconds(5))
                .maxIdleTimeout(Duration.ofSeconds(10))
                .build();
        client.connect();
        return client;
    }

    /** 单流单查询（RFC 9250）：写 2 字节长度前缀 + 报文后半关输出，再读回同格式响应。 */
    private static Message doQuery(QuicClientConnection client, Message request) throws IOException {
        byte[] wire = request.toWire();
        QuicStream stream = client.createStream(true);
        OutputStream out = stream.getOutputStream();
        out.write((wire.length >> 8) & 0xFF);
        out.write(wire.length & 0xFF);
        out.write(wire);
        out.flush();
        out.close();
        InputStream in = stream.getInputStream();
        int high = in.read();
        int low = in.read();
        if (high < 0 || low < 0) {
            throw new IOException("服务端未返回响应（流被提前终止）");
        }
        int length = (high << 8) | low;
        byte[] payload = in.readNBytes(length);
        if (payload.length != length) {
            throw new IOException("响应短读: 期望 " + length + " 实际 " + payload.length);
        }
        return new Message(payload);
    }
}