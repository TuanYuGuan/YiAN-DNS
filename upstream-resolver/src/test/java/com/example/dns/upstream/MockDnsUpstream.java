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

package com.example.dns.upstream;

import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 测试辅助：进程内 mock DNS 上游（UDP/TCP），支持指定 rcode、应答 IP、延迟与静默丢弃。
 */
final class MockDnsUpstream implements AutoCloseable {

    private final DatagramSocket udpSocket;
    private final ServerSocket tcpSocket;
    private final AtomicInteger udpCount = new AtomicInteger();
    private final AtomicInteger tcpCount = new AtomicInteger();
    private final int rcode;
    private final String answerIp;
    private final long delayMs;
    private final boolean drop;

    private MockDnsUpstream(DatagramSocket udpSocket, ServerSocket tcpSocket,
                            int rcode, String answerIp, long delayMs, boolean drop) {
        this.udpSocket = udpSocket;
        this.tcpSocket = tcpSocket;
        this.rcode = rcode;
        this.answerIp = answerIp;
        this.delayMs = delayMs;
        this.drop = drop;
    }

    static MockDnsUpstream udp(int rcode, String answerIp) throws IOException {
        return udp(rcode, answerIp, 0, false);
    }

    static MockDnsUpstream udp(int rcode, String answerIp, long delayMs, boolean drop)
            throws IOException {
        DatagramSocket socket = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
        MockDnsUpstream mock = new MockDnsUpstream(socket, null, rcode, answerIp, delayMs, drop);
        Thread.ofVirtual().start(mock::udpLoop);
        return mock;
    }

    static MockDnsUpstream tcp(int rcode, String answerIp) throws IOException {
        ServerSocket server = new ServerSocket();
        server.bind(new InetSocketAddress("127.0.0.1", 0));
        MockDnsUpstream mock = new MockDnsUpstream(null, server, rcode, answerIp, 0, false);
        Thread.ofVirtual().start(mock::tcpLoop);
        return mock;
    }

    int port() {
        return udpSocket != null ? udpSocket.getLocalPort() : tcpSocket.getLocalPort();
    }

    int udpCount() {
        return udpCount.get();
    }

    int tcpCount() {
        return tcpCount.get();
    }

    private void udpLoop() {
        byte[] buffer = new byte[4096];
        while (udpSocket != null && !udpSocket.isClosed()) {
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                udpSocket.receive(packet);
            } catch (SocketException e) {
                return;
            } catch (IOException e) {
                continue;
            }
            udpCount.incrementAndGet();
            if (drop) {
                continue;
            }
            try {
                sleep(delayMs);
                byte[] query = Arrays.copyOf(packet.getData(), packet.getLength());
                byte[] response = buildResponse(query);
                udpSocket.send(new DatagramPacket(response, response.length, packet.getSocketAddress()));
            } catch (Exception ignored) {
                // 测试 mock 忽略单包错误
            }
        }
    }

    private void tcpLoop() {
        while (tcpSocket != null && !tcpSocket.isClosed()) {
            try (Socket client = tcpSocket.accept()) {
                DataInputStream in = new DataInputStream(client.getInputStream());
                int length = in.readUnsignedShort();
                byte[] query = new byte[length];
                in.readFully(query);
                tcpCount.incrementAndGet();
                byte[] response = buildResponse(query);
                OutputStream out = client.getOutputStream();
                out.write(response.length >>> 8);
                out.write(response.length & 0xFF);
                out.write(response);
                out.flush();
            } catch (IOException e) {
                if (tcpSocket.isClosed()) {
                    return;
                }
            }
        }
    }

    private byte[] buildResponse(byte[] query) throws IOException {
        Message request = new Message(query);
        Message response = new Message(request.getHeader().getID());
        response.getHeader().setFlag(Flags.QR);
        if (request.getHeader().getFlag(Flags.RD)) {
            response.getHeader().setFlag(Flags.RD);
        }
        response.getHeader().setRcode(rcode);
        if (request.getQuestion() != null) {
            response.addRecord(request.getQuestion(), Section.QUESTION);
        }
        if (rcode == Rcode.NOERROR && answerIp != null && request.getQuestion() != null) {
            response.addRecord(
                    new org.xbill.DNS.ARecord(request.getQuestion().getName(), DClass.IN, 60,
                            InetAddress.getByName(answerIp)),
                    Section.ANSWER);
        }
        return response.toWire();
    }

    static byte[] buildQuery(String qname) throws IOException {
        return TestRecords.queryWire(qname);
    }

    static com.example.dns.api.DnsRequest dnsRequest(String qname, byte[] wire) {
        return new com.example.dns.api.DnsRequest(
                "test-" + qname, "127.0.0.1", qname, RecordType.A,
                true, System.currentTimeMillis(), wire);
    }

    /** 选取一个当前未被监听的 UDP 端口（绑定后立即释放）。 */
    static int deadPort() throws IOException {
        try (ServerSocket probe = new ServerSocket(0)) {
            return probe.getLocalPort();
        }
    }

    private static void sleep(long ms) throws InterruptedException {
        if (ms > 0) {
            Thread.sleep(ms);
        }
    }

    @Override
    public void close() {
        if (udpSocket != null) {
            udpSocket.close();
        }
        if (tcpSocket != null) {
            try {
                tcpSocket.close();
            } catch (IOException ignored) {
                // 忽略
            }
        }
    }
}