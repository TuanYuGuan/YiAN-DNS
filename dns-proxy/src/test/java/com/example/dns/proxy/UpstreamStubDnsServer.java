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

import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 测试用 UDP 上游 DNS 桩：可切换“正常应答 / SERVFAIL / 丢弃”三种模式，
 * 并统计实际收到的请求次数，用于验证熔断期间是否真的跳过了上游。
 */
final class UpstreamStubDnsServer implements AutoCloseable {

    enum Mode {
        /** 返回 NOERROR（上游恢复服务）。 */
        NOERROR,
        /** 返回 SERVFAIL（上游可用但解析失败，计入熔断失败计数）。 */
        SERVFAIL,
        /** 静默丢弃（上游不可达）。 */
        DROP
    }

    private final DatagramSocket socket;
    private final Thread worker;
    private final AtomicInteger received = new AtomicInteger();
    private volatile Mode mode;
    private volatile boolean running = true;

    UpstreamStubDnsServer(Mode initialMode) throws IOException {
        this.socket = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
        this.socket.setSoTimeout(200);
        this.mode = initialMode;
        this.worker = Thread.ofVirtual().name("stub-udp-upstream", 0).start(this::loop);
    }

    int port() {
        return socket.getLocalPort();
    }

    /** 统计累计收到并被计入熔断判定的请求数。 */
    int receivedCount() {
        return received.get();
    }

    void mode(Mode newMode) {
        this.mode = newMode;
    }

    private void loop() {
        byte[] buffer = new byte[4096];
        while (running) {
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                socket.receive(packet);
            } catch (SocketTimeoutException e) {
                continue;
            } catch (IOException e) {
                return;
            }
            received.incrementAndGet();
            Mode current = mode;
            if (current == Mode.DROP) {
                continue;
            }
            try {
                byte[] reply = buildReply(packet.getData(), packet.getLength(), current);
                socket.send(new DatagramPacket(reply, reply.length, packet.getSocketAddress()));
            } catch (Exception ignored) {
                // 桩只用于测试，构造/发送失败保持静默
            }
        }
    }

    private static byte[] buildReply(byte[] data, int length, Mode mode) throws IOException {
        Message request = new Message(Arrays.copyOf(data, length));
        Message response = new Message();
        response.getHeader().setID(request.getHeader().getID());
        response.getHeader().setFlag(Flags.QR);
        response.getHeader().setRcode(mode == Mode.SERVFAIL ? Rcode.SERVFAIL : Rcode.NOERROR);
        Record question = request.getQuestion();
        if (question != null) {
            response.addRecord(question, Section.QUESTION);
        }
        return response.toWire();
    }

    @Override
    public void close() {
        running = false;
        socket.close();
        try {
            worker.join(1_000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}