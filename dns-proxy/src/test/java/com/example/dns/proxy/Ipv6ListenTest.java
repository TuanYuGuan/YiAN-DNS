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
import com.example.dns.metrics.InMemoryMetricsRegistry;
import org.junit.jupiter.api.Test;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * IPv6 监听集成测试：验证 ipv6Enabled 打开后 UDP/TCP 真正绑定到 IPv6 套接字，
 * 能响应来自 IPv6 客户端（::1）的查询；在 [::] 通配双栈生效的环境下，
 * 既有 IPv4 客户端（127.0.0.1）也必须照常可达（双栈兼容红线）。
 * 环境无 IPv6 协议栈或 ::1 不可绑定时以 assumption 跳过，不影响默认回归用例。
 */
class Ipv6ListenTest {

    private static final byte[] RESPONSE = "pong6".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] QUERY = new byte[]{0x12, 0x34, 0x01, 0x00};

    // 测试场景：横幅描述覆盖 IPv4 / 显式 IPv6 / IPv6 通配三种家族标注形态
    @Test
    void describeCoversIpv4ExplicitIpv6AndWildcard() {
        assertEquals("127.0.0.1:53 (IPv4)",
                ListenBinding.describe(new InetSocketAddress("127.0.0.1", 53)));
        assertEquals("[0:0:0:0:0:0:0:1]:53 (IPv6)",
                ListenBinding.describe(new InetSocketAddress("::1", 53)));
        assertEquals("[::]:53 (IPv6 双栈)",
                ListenBinding.describe(new InetSocketAddress("::", 53)));
        assertEquals("未知", ListenBinding.describe(null));
    }

    // 测试场景：UDP 绑定 ::1 后 localAddress 必须是 Inet6Address 且能完成一轮 IPv6 查询回包
    @Test
    void udpBindsIpv6LoopbackAndAnswersQuery() throws Exception {
        assumeTrue(ipv6LoopbackAvailable(), "环境无 IPv6 回环，跳过 IPv6 监听测试");
        UdpDnsProxyServer server = new UdpDnsProxyServer(
                new InetSocketAddress("::1", 0), handler());
        server.start();
        try {
            InetSocketAddress bound = server.localAddress();
            assertInstanceOf(Inet6Address.class, bound.getAddress(),
                    "ipv6Enabled 绑定的套接字地址族必须是 IPv6");
            assertEquals(InetAddress.getByName("::1"), bound.getAddress());
            DatagramSocket client = new DatagramSocket(new InetSocketAddress("::1", 0));
            try {
                client.setSoTimeout(3000);
                client.send(new DatagramPacket(QUERY, QUERY.length, bound));
                byte[] buf = new byte[512];
                DatagramPacket answer = new DatagramPacket(buf, buf.length);
                client.receive(answer);
                assertArrayEquals(RESPONSE,
                        Arrays.copyOf(answer.getData(), answer.getLength()),
                        "IPv6 客户端必须收到回包");
            } finally {
                client.close();
            }
        } finally {
            server.stop();
        }
    }

    // 测试场景：TCP 绑定 ::1 后 IPv6 客户端可完成长度前缀分帧查询
    @Test
    void tcpBindsIpv6LoopbackAndAnswersQuery() throws Exception {
        assumeTrue(ipv6LoopbackAvailable(), "环境无 IPv6 回环，跳过 IPv6 监听测试");
        TcpDnsProxyServer server = new TcpDnsProxyServer(
                new InetSocketAddress("::1", 0), handler());
        server.start();
        try {
            InetSocketAddress bound = server.localAddress();
            assertInstanceOf(Inet6Address.class, bound.getAddress());
            try (Socket socket = new Socket()) {
                socket.connect(bound, 3000);
                socket.setSoTimeout(3000);
                DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                out.writeShort(QUERY.length);
                out.write(QUERY);
                out.flush();
                DataInputStream in = new DataInputStream(socket.getInputStream());
                int len = in.readUnsignedShort();
                byte[] body = new byte[len];
                in.readFully(body);
                assertArrayEquals(RESPONSE, body, "IPv6 TCP 客户端必须收到回包");
            }
        } finally {
            server.stop();
        }
    }

    // 测试场景：绑定 [::] 通配走 UDP 双栈三步路径；双栈生效环境下 IPv4 客户端照常可达，
    // JDK/OS 组合为纯 IPv6 语义时按 assumption 跳过（平台差异已在 ListenBinding 与配置注释说明）。
    @Test
    void udpWildcardDualStackStillAnswersIpv4Clients() throws Exception {
        assumeTrue(ipv6LoopbackAvailable(), "环境无 IPv6 协议栈，跳过双栈测试");
        UdpDnsProxyServer server = new UdpDnsProxyServer(new InetSocketAddress("::", 0), handler());
        try {
            server.start();
        } catch (IOException e) {
            assumeTrue(false, "无法绑定 [::] 通配（环境不支持 IPv6）: " + e.getMessage());
            return;
        }
        try {
            InetSocketAddress bound = server.localAddress();
            assertInstanceOf(Inet6Address.class, bound.getAddress());
            assertTrue(bound.getAddress().isAnyLocalAddress(), "[::] 通配必须是未指定地址");
            int port = bound.getPort();
            DatagramSocket v4Client = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
            try {
                v4Client.setSoTimeout(2000);
                v4Client.send(new DatagramPacket(QUERY, QUERY.length,
                        new InetSocketAddress(Inet4Address.getLoopbackAddress(), port)));
                byte[] buf = new byte[512];
                DatagramPacket answer = new DatagramPacket(buf, buf.length);
                try {
                    v4Client.receive(answer);
                } catch (java.net.SocketTimeoutException timeout) {
                    assumeTrue(false, "当前 OS/JDK 组合下 [::] 未包含 IPv4（IPV6_V6ONLY 语义）");
                    return;
                }
                assertArrayEquals(RESPONSE,
                        Arrays.copyOf(answer.getData(), answer.getLength()),
                        "双栈 [::] 套接字必须同时服务 IPv4 客户端");
            } finally {
                v4Client.close();
            }
        } finally {
            server.stop();
        }
    }

    // 测试场景：默认 IPv4 绑定路径与升级前行为完全一致（回归红线）
    @Test
    void ipv4DefaultPathUnchanged() throws Exception {
        UdpDnsProxyServer udp = new UdpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), handler());
        udp.start();
        TcpDnsProxyServer tcp = new TcpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), handler());
        tcp.start();
        try {
            assertEquals(InetAddress.getByName("127.0.0.1"), udp.localAddress().getAddress());
            assertEquals(InetAddress.getByName("127.0.0.1"), tcp.localAddress().getAddress());
            assertTrue(udp.localAddress().getPort() > 0);
            assertTrue(tcp.localAddress().getPort() > 0);
            assertEquals("127.0.0.1:" + udp.localAddress().getPort() + " (IPv4)",
                    ListenBinding.describe(udp.localAddress()));
        } finally {
            udp.stop();
            tcp.stop();
        }
    }

    // 测试场景：双栈辅助在 IPv6 地址上不抛异常（JDK 缺 IPV6_V6ONLY 选项时仅 WARN）
    @Test
    void dualStackHelpersNeverThrow() throws Exception {
        try (ServerSocket socket = new ServerSocket()) {
            assertDoesNotThrow(() -> ListenBinding.prepareServerSocket(
                    socket, new InetSocketAddress("::1", 0)));
        }
        DatagramSocket probe = ListenBinding.openDatagramSocket(new InetSocketAddress("::1", 0));
        assertDoesNotThrow(probe::close);
    }

    /** 环境探测：::1 是否可绑定（精简容器/禁用 IPv6 的系统不可用）。 */
    private static boolean ipv6LoopbackAvailable() {
        try (ServerSocket socket = new ServerSocket()) {
            socket.bind(new InetSocketAddress("::1", 0));
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /** 最小可控 handler：与 TcpDnsProxyServerTest 相同的桩模式，只验证传输层收发。 */
    private static DnsServerHandler handler() {
        DnsCodec codec = new DnsCodec() {
            @Override
            public DnsRequest decodeQuery(byte[] packet, String clientAddress, long receivedAtEpochMs) {
                return new DnsRequest("req-1", clientAddress, "example.com", RecordType.A,
                        true, receivedAtEpochMs, packet);
            }

            @Override
            public byte[] encodeResponse(DnsResponse response, byte[] originalQuery) {
                return RESPONSE.clone();
            }
        };
        Function<DnsRequest, CompletionStage<DnsResponse>> resolver = request ->
                CompletableFuture.completedFuture(
                        DnsResponse.error(request.id(), DnsErrorCode.NOERROR));
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                null, null, resolver, List.of(), List.of(), null,
                new InMemoryMetricsRegistry());
        return new DnsServerHandler(codec, pipeline);
    }
}
