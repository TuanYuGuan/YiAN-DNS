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

package com.example.dns.proxy;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.core.codec.DnsCodec;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.plugin.DnsResponseFilter;
import com.example.dns.plugin.ResponseFilterDecision;
import org.junit.jupiter.api.Test;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TCP DNS 前置监听器的单元测试：聚焦 RFC 1035 两字节长度前缀分帧、
 * 活跃连接计数的 open/close 成对性，以及连接级异常时的资源回收。
 */
class TcpDnsProxyServerTest {

    private static final byte[] RESPONSE = "pong".getBytes(StandardCharsets.US_ASCII);

    // Test scenario: 正常查询按两字节长度前缀分帧写入，服务端回包内容与编码器输出完全一致
    @Test
    void respondsToQueryWithLengthPrefixedFraming() throws Exception {
        ConnectionsTracker tracker = new ConnectionsTracker();
        TcpDnsProxyServer server = startServer(RESPONSE, false, tracker);
        try (Socket socket = connect(server)) {
            writeQuery(socket, new byte[]{0x12, 0x34, 0x01, 0x00});

            DataInputStream in = new DataInputStream(socket.getInputStream());
            int length = in.readUnsignedShort();
            byte[] body = new byte[length];
            in.readFully(body);

            assertEquals(RESPONSE.length, length, "回包长度必须等于编码器输出长度");
            assertArrayEquals(RESPONSE, body, "回包内容必须与编码器输出一致");
            assertEquals(1L, tracker.activeCount("TCP"), "连接处理期间活跃计数应为 1");
            assertTrue(socket.isConnected(), "查询结束后连接应保持可用");
        } finally {
            server.stop();
        }
    }

    // Test scenario: 两条并发连接各自收发一帧，活跃计数为 2，全部断开后归零（open/close 成对）
    @Test
    void connectionCounterIsBalancedAcrossConcurrentConnections() throws Exception {
        ConnectionsTracker tracker = new ConnectionsTracker();
        TcpDnsProxyServer server = startServer(RESPONSE, false, tracker);
        try {
            try (Socket first = connect(server); Socket second = connect(server)) {
                writeQuery(first, new byte[]{1});
                writeQuery(second, new byte[]{2});
                assertArrayEquals(RESPONSE, readResponse(first), "第一条连接必须收到回包");
                assertArrayEquals(RESPONSE, readResponse(second), "第二条连接必须收到回包");
                assertEquals(2L, tracker.activeCount("TCP"), "两条在途连接的活跃计数应为 2");
                assertEquals(2L, tracker.totalActive(), "totalActive 应与 TCP 计数一致");
            }
            awaitCount(tracker, 0L, "全部连接断开后活跃计数必须归零");
        } finally {
            server.stop();
        }
        assertEquals(0L, tracker.activeCount("TCP"), "服务停止后计数必须归零");
    }

    // Test scenario: 收到 0 长度帧属于非法分帧，服务端立即关闭连接并释放计数
    @Test
    void zeroLengthFrameClosesConnectionAndReleasesCount() throws Exception {
        ConnectionsTracker tracker = new ConnectionsTracker();
        TcpDnsProxyServer server = startServer(RESPONSE, false, tracker);
        try (Socket socket = connect(server)) {
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            out.writeShort(0);
            out.flush();

            assertEquals(-1, socket.getInputStream().read(), "非法长度必须导致服务端关闭连接");
            awaitCount(tracker, 0L, "非法帧断开后活跃计数必须归零");
        } finally {
            server.stop();
        }
    }

    // Test scenario: 编码结果超过 65535 字节上限时服务端断开连接而不是写出残缺分帧
    @Test
    void oversizedEncodedResponseClosesConnection() throws Exception {
        ConnectionsTracker tracker = new ConnectionsTracker();
        TcpDnsProxyServer server = startServer(new byte[65_536], false, tracker);
        try (Socket socket = connect(server)) {
            writeQuery(socket, new byte[]{3, 4});
            assertEquals(-1, socket.getInputStream().read(), "超长回包必须导致连接被关闭");
            awaitCount(tracker, 0L, "超长回包断开后活跃计数必须归零");
        } finally {
            server.stop();
        }
    }

    // Test scenario: 链路丢弃该查询（handler 返回 null）时不回包但连接保持，计数仍为 1
    @Test
    void droppedQueryKeepsConnectionOpen() throws Exception {
        ConnectionsTracker tracker = new ConnectionsTracker();
        TcpDnsProxyServer server = startServer(RESPONSE, true, tracker);
        try (Socket socket = connect(server)) {
            writeQuery(socket, new byte[]{5});
            socket.setSoTimeout(400);
            try {
                assertEquals(-1, socket.getInputStream().read(), "丢弃查询不应返回数据");
            } catch (java.net.SocketTimeoutException expected) {
                // 预期：连接保持且无回包，客户端读等待到超时
            }
            assertFalse(socket.isClosed(), "丢弃查询不应关闭连接");
            assertEquals(1L, tracker.activeCount("TCP"), "连接保持期间计数应仍为 1");
        }
        awaitCount(tracker, 0L, "连接断开后计数必须归零");
        server.stop();
    }

    // Test scenario: stop 后监听端口必须可被重新绑定，且不会残留监听 socket
    @Test
    void stopReleasesListenPort() throws Exception {
        TcpDnsProxyServer server = startServer(RESPONSE, false, null);
        InetSocketAddress address = server.localAddress();
        assertNotNull(address, "启动后必须暴露真实监听地址");
        assertTrue(address.getPort() > 0, "监听端口不能是占位符 0");

        server.stop();
        try (ServerSocket rebind = new ServerSocket()) {
            rebind.setReuseAddress(true);
            bindEventually(rebind, address);
            assertEquals(address.getPort(), rebind.getLocalPort(), "停止后端口必须可重新绑定");
        }
    }

    // Test scenario: 未注入连接追踪器时仍能正常处理查询（单参构造器路径，不产生计数副作用）
    @Test
    void worksWithoutConnectionTracker() throws Exception {
        TcpDnsProxyServer server = new TcpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), handler(RESPONSE, false));
        server.start();
        try (Socket socket = connect(server)) {
            writeQuery(socket, new byte[]{9, 9});
            assertArrayEquals(RESPONSE, readResponse(socket), "未注入追踪器时仍必须正常回包");
            assertTrue(socket.isConnected(), "查询结束后连接应保持可用");
        } finally {
            server.stop();
        }
    }

    private static TcpDnsProxyServer startServer(byte[] encodedResponse, boolean drop,
                                                 ConnectionsTracker tracker) throws IOException {
        TcpDnsProxyServer server = new TcpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), handler(encodedResponse, drop), tracker);
        server.start();
        return server;
    }

    /** 用最小可控的 codec + 管道构造真实 handler，只保留 TCP 分帧与连接生命周期这两个关注点。 */
    private static DnsServerHandler handler(byte[] encodedResponse, boolean drop) {
        DnsCodec codec = new DnsCodec() {
            @Override
            public DnsRequest decodeQuery(byte[] packet, String clientAddress, long receivedAtEpochMs) {
                return new DnsRequest("req-1", clientAddress, "example.com", RecordType.A,
                        true, receivedAtEpochMs, packet);
            }

            @Override
            public byte[] encodeResponse(DnsResponse response, byte[] originalQuery) {
                return encodedResponse.clone();
            }
        };
        Function<DnsRequest, CompletionStage<DnsResponse>> resolver = request ->
                CompletableFuture.completedFuture(
                        DnsResponse.error(request.id(), DnsErrorCode.NOERROR));
        List<DnsResponseFilter> responseFilters = drop ? List.of(new DnsResponseFilter() {
            @Override
            public ResponseFilterDecision filter(DnsRequest request, DnsResponse response) {
                return new ResponseFilterDecision.Drop();
            }

            @Override
            public String getName() {
                return "test-drop";
            }

            @Override
            public String getVersion() {
                return "1.0";
            }

            @Override
            public String getDescription() {
                return "测试用丢弃过滤器";
            }
        }) : List.of();
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                null, null, resolver, List.of(), responseFilters, null,
                new InMemoryMetricsRegistry());
        return new DnsServerHandler(codec, pipeline);
    }

    private static Socket connect(TcpDnsProxyServer server) throws IOException {
        Socket socket = new Socket();
        socket.connect(server.localAddress(), 2_000);
        socket.setSoTimeout(3_000);
        return socket;
    }

    private static void writeQuery(Socket socket, byte[] payload) throws IOException {
        DataOutputStream out = new DataOutputStream(socket.getOutputStream());
        out.writeShort(payload.length);
        out.write(payload);
        out.flush();
    }

    private static byte[] readResponse(Socket socket) throws IOException {
        DataInputStream in = new DataInputStream(socket.getInputStream());
        int length = in.readUnsignedShort();
        byte[] body = new byte[length];
        in.readFully(body);
        return body;
    }

    /** 连接线程异步执行 finally，轮询等待计数到达期望值。 */
    private static void awaitCount(ConnectionsTracker tracker, long expected, String message)
            throws InterruptedException {
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (tracker.activeCount("TCP") != expected && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
        assertEquals(expected, tracker.activeCount("TCP"), message);
    }

    /** Windows 上端口可能短暂处于 TIME_WAIT，绑定重试直到成功或超时。 */
    private static void bindEventually(ServerSocket socket, InetSocketAddress address) throws Exception {
        long deadline = System.nanoTime() + 3_000_000_000L;
        while (true) {
            try {
                socket.bind(address);
                return;
            } catch (java.net.BindException e) {
                if (System.nanoTime() >= deadline) {
                    throw e;
                }
                Thread.sleep(50);
            }
        }
    }
}