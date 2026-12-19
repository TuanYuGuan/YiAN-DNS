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

    // ===== Slowloris 防御（绝对存活时间 + 连接准入闸门）回归 =====

    /**
     * Test scenario: Slowloris 攻击者连接后只发 1 个字节（半截长度前缀）并保持——
     * 绝对存活时间（maxRequestSeconds=1）到点必须强制断开，绝不允许"无限续命"。
     */
    @Test
    void slowlorisHalfPrefixConnectionKilledByAbsoluteTimeout() throws Exception {
        ConnectionsTracker tracker = new ConnectionsTracker();
        TcpDnsProxyServer server = new TcpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), handler(RESPONSE, false),
                tracker, 1, null);
        server.start();
        try (Socket socket = connect(server)) {
            socket.getOutputStream().write(new byte[] {0x00});
            socket.getOutputStream().flush();

            long startNanos = System.nanoTime();
            socket.setSoTimeout(5_000);
            int read = socket.getInputStream().read();
            long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000;

            assertEquals(-1, read, "慢速连接（半截报文不发完）必须在绝对时限后被服务端关闭");
            assertTrue(elapsedMs < 2_500, "必须在 maxRequest 窗口附近断开而不是挂死: "
                    + elapsedMs + "ms");
            assertTrue(elapsedMs >= 500, "窗口未到点不得提前断开: " + elapsedMs + "ms");
        } finally {
            server.stop();
        }
    }

    /**
     * Test scenario: 连接准入闸门（单 IP 限额 2）——前两条连接占满后，
     * 第三条连接必须被服务端立即关闭（进入下游计数之前拒绝）。
     */
    @Test
    void perIpConnectionLimitRejectsExcessConnections() throws Exception {
        ConnectionGuard guard = new ConnectionGuard(2, 100, null);
        TcpDnsProxyServer server = new TcpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), handler(RESPONSE, false),
                null, 10, guard);
        server.start();
        Socket first = null;
        Socket second = null;
        try {
            first = connect(server);
            second = connect(server);
            // 前两条连接保持打开（占用限额）。
            // 等待两个 serve 虚拟线程完成 tryAccept：每连接独立虚拟线程，准入执行
            // 顺序不确定——third 若在计数就位前到达会被误放行并挂在读循环（高负载下
            // 稳定复现的既有测试时序缺陷），此处把前提确定化；原断言语义不变。
            long deadline = System.currentTimeMillis() + 2_000L;
            while (guard.ipActive("127.0.0.1") < 2
                    && System.currentTimeMillis() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(2, guard.ipActive("127.0.0.1"),
                    "前两条连接必须已计入单 IP 限额桶（前提校验）");
            try (Socket third = connect(server)) {
                third.setSoTimeout(3_000);
                assertEquals(-1, third.getInputStream().read(),
                        "超过单 IP 限额的第三条连接必须被立即拒绝关闭");
            }
        } finally {
            closeQuietlySocket(first);
            closeQuietlySocket(second);
            server.stop();
        }
    }

    /**
     * Test scenario: 正常客户端 Keep-Alive 复用不受绝对时限误杀——
     * 第一个报文完整收发后，空闲 1.5 秒（> maxRequestSeconds=1）再发第二个报文仍正常应答。
     */
    @Test
    void keepAliveReuseNotKilledByAbsoluteTimeout() throws Exception {
        TcpDnsProxyServer server = new TcpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), handler(RESPONSE, false),
                null, 1, null);
        server.start();
        try (Socket socket = connect(server)) {
            writeQuery(socket, new byte[] {1, 2});
            assertArrayEquals(RESPONSE, readResponse(socket), "首个报文必须正常应答");

            Thread.sleep(1_500);
            writeQuery(socket, new byte[] {3, 4});
            assertArrayEquals(RESPONSE, readResponse(socket),
                    "报文间隔超过绝对时限的 Keep-Alive 复用不得被误杀（IDLE 窗口语义）");
        } finally {
            server.stop();
        }
    }

    /**
     * Test scenario: MiMO 二阶修复回归——payload 字节滴灌续命（红队 PoC 实测 30.1s 存活）。
     * 攻击者快速发长度前缀后每 150ms 喂 1 字节 payload：旧实现 readFully 只在 payload
     * 开始时设一次 soTimeout，内部逐字节读每次都在窗口内返回，绝对死线形同虚设；
     * 修复后每次 read 前重算 remaining，死线（2s）到点立即强杀。
     */
    @Test
    void slowPayloadByteDripKilledByAbsoluteDeadline() throws Exception {
        TcpDnsProxyServer server = new TcpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), handler(RESPONSE, false),
                null, 2, null);
        server.start();
        try (Socket socket = connect(server)) {
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            // 快速发长度前缀（payload 声明 40 字节），随后每 150ms 喂 1 字节
            out.writeShort(40);
            out.flush();
            long startNanos = System.nanoTime();
            socket.setSoTimeout(6_000);
            for (int i = 0; i < 40; i++) {
                try {
                    out.write(0x41);
                    out.flush();
                } catch (IOException brokenPipe) {
                    break; // 服务端已强杀连接（预期），继续写会断管
                }
                Thread.sleep(150);
            }
            int read;
            try {
                read = socket.getInputStream().read();
            } catch (java.net.SocketException killed) {
                // Windows 特性：服务端强杀后客户端仍在对端已关闭的 socket 上滴灌写入，
                // 触发 RST 后读表现为"软件中止已建立的连接"（SocketException）而非 EOF——
                // 该异常本身就是强杀达成的证据，与 EOF 语义等价
                read = -1;
            }
            long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000;

            assertEquals(-1, read, "payload 字节滴灌必须在绝对死线（2s）后被强杀断开");
            assertTrue(elapsedMs >= 1_500 && elapsedMs < 4_500,
                    "必须在绝对死线附近断开（而非拖满 6s 滴灌周期）: " + elapsedMs + "ms");
        } finally {
            server.stop();
        }
    }

    private static void closeQuietlySocket(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }
}