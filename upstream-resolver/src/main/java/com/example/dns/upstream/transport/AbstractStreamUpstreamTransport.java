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

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;

/**
 * 面向字节流的 DNS-over-TCP/DoT 共用基类：
 * RFC 1035 两字节大端长度前缀 framing，短连接（每次 exchange 建立并关闭）。
 */
abstract class AbstractStreamUpstreamTransport implements UpstreamTransport {

    private static final int MAX_MESSAGE_SIZE = 65_535;

    private final InetSocketAddress server;

    AbstractStreamUpstreamTransport(InetSocketAddress server) {
        this.server = server;
    }

    @Override
    public String authority() {
        return server.getAddress().getHostAddress() + ":" + server.getPort();
    }

    protected final InetSocketAddress server() {
        return server;
    }

    /** 子类返回已连接（并完成握手）的流式 Socket。 */
    protected abstract Socket connect(int connectTimeoutMs, int readTimeoutMs) throws IOException;

    @Override
    public final byte[] exchange(byte[] query, Duration timeout) throws IOException {
        if (query.length > MAX_MESSAGE_SIZE) {
            throw new IOException("查询报文过大: " + query.length);
        }
        int timeoutMs = (int) Math.min(Math.max(timeout.toMillis(), 1), Integer.MAX_VALUE);
        try (Socket socket = connect(timeoutMs, timeoutMs)) {
            socket.setSoTimeout(timeoutMs);
            OutputStream out = socket.getOutputStream();
            out.write(query.length >>> 8);
            out.write(query.length & 0xFF);
            out.write(query);
            out.flush();
            DataInputStream in = new DataInputStream(socket.getInputStream());
            int length;
            try {
                length = in.readUnsignedShort();
            } catch (IOException e) {
                throw e;
            }
            if (length == 0) {
                throw new IOException("上游返回空报文: " + authority());
            }
            byte[] response = new byte[length];
            try {
                in.readFully(response);
            } catch (java.io.EOFException e) {
                throw new SocketTimeoutException("上游应答不完整: " + authority());
            }
            return response;
        }
    }

    @Override
    public void close() {
    }
}