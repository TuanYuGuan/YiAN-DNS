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

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.Arrays;

/**
 * UDP 上游：单次 exchange 用独立 DatagramSocket 收发；
 * 按事务 ID 过滤应答，抵御无关 UDP 包干扰；超时抛 SocketTimeoutException。
 */
public final class UdpUpstreamTransport implements UpstreamTransport {

    private final InetSocketAddress server;

    public UdpUpstreamTransport(InetSocketAddress server) {
        this.server = server;
    }

    @Override
    public String authority() {
        return server.getAddress().getHostAddress() + ":" + server.getPort();
    }

    @Override
    public byte[] exchange(byte[] query, Duration timeout) throws IOException {
        int timeoutMs = (int) Math.min(Math.max(timeout.toMillis(), 1), Integer.MAX_VALUE);
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(timeoutMs);
            socket.send(new DatagramPacket(query, query.length, server));
            byte[] buffer = new byte[4096];
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            long deadline = System.nanoTime() + timeout.toNanos();
            while (true) {
                long remainingMs = (deadline - System.nanoTime()) / 1_000_000;
                if (remainingMs <= 0) {
                    throw new SocketTimeoutException("UDP 上游超时: " + authority());
                }
                socket.setSoTimeout((int) Math.min(remainingMs, Integer.MAX_VALUE));
                socket.receive(packet);
                if (packet.getLength() >= 2 && matchesId(query, packet.getData(), packet.getLength())) {
                    return Arrays.copyOf(packet.getData(), packet.getLength());
                }
            }
        }
    }

    private boolean matchesId(byte[] query, byte[] response, int length) {
        return length >= 2 && query.length >= 2
                && query[0] == response[0] && query[1] == response[1];
    }

    @Override
    public void close() {
    }
}