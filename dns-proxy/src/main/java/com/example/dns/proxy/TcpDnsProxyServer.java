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

import com.example.dns.metrics.ConnectionsTracker;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * TCP 监听：RFC 1035 两字节长度前缀分帧，单连接可连续处理多个查询。
 * 每个连接在独立虚拟线程中处理，与 UDP 共用 DnsServerHandler。
 */
public final class TcpDnsProxyServer implements DnsProxyServer {

    private static final int MAX_MESSAGE_LENGTH = 65_535;

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final ConnectionsTracker connections;
    private final AtomicInteger connectionCount = new AtomicInteger();
    private volatile boolean running;
    private ServerSocket serverSocket;
    private Thread acceptThread;

    public TcpDnsProxyServer(InetSocketAddress bindAddress, DnsServerHandler handler) {
        this(bindAddress, handler, null);
    }

    public TcpDnsProxyServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                             ConnectionsTracker connections) {
        this.bindAddress = bindAddress;
        this.handler = handler;
        this.connections = connections;
    }

    /**
     * 打开 TCP 监听：ServerSocket 天然是“创建/绑定”两步，IPv6 时在 bind 前
     * 经 {@link ListenBinding} 追加 {@code IPV6_V6ONLY=false}（双栈）；
     * IPv4 路径不设置任何选项，与升级前行为完全一致。
     */
    @Override
    public void start() throws IOException {
        serverSocket = new ServerSocket();
        try {
            ListenBinding.prepareServerSocket(serverSocket, bindAddress);
            serverSocket.bind(bindAddress);
        } catch (IOException | RuntimeException e) {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
                // 绑定失败路径统一抛给调用方，关闭异常忽略
            }
            throw e;
        }
        running = true;
        acceptThread = Thread.ofVirtual().name("dns-tcp-accept").start(this::acceptLoop);
    }

    @Override
    public void stop() {
        running = false;
        if (serverSocket != null && !serverSocket.isClosed()) {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
            }
        }
        if (acceptThread != null) {
            acceptThread.interrupt();
            try {
                acceptThread.join(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    @Override
    public InetSocketAddress localAddress() {
        return serverSocket == null ? bindAddress : (InetSocketAddress) serverSocket.getLocalSocketAddress();
    }

    private void acceptLoop() {
        while (running && serverSocket != null && !serverSocket.isClosed()) {
            Socket socket;
            try {
                socket = serverSocket.accept();
            } catch (IOException e) {
                if (running) {
                    continue;
                }
                break;
            }
            int conn = connectionCount.incrementAndGet();
            try {
                // 连接计数必须在连接线程内 open，保证与 finally 的 close 成对；
                // 若线程启动失败（如线程创建受限），此处不 open，只需关闭 socket，计数不会被污染。
                Thread.ofVirtual().name("dns-tcp-conn-" + conn).start(() -> serve(socket));
            } catch (RuntimeException | Error e) {
                closeQuietly(socket);
            }
        }
    }

    private void serve(Socket socket) {
        boolean opened = false;
        try (socket) {
            InetSocketAddress client = (InetSocketAddress) socket.getRemoteSocketAddress();
            if (connections != null) {
                connections.open("TCP");
                opened = true;
            }
            socket.setSoTimeout(30_000);
            DataInputStream in = new DataInputStream(socket.getInputStream());
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            while (running && !socket.isClosed()) {
                int length;
                try {
                    length = in.readUnsignedShort();
                } catch (EOFException e) {
                    break;
                }
                if (length == 0 || length > MAX_MESSAGE_LENGTH) {
                    break;
                }
                byte[] payload = new byte[length];
                in.readFully(payload);

                byte[] encoded = handler.process(payload, client, "TCP");
                if (encoded == null) {
                    continue;
                }
                if (encoded.length > MAX_MESSAGE_LENGTH) {
                    break;
                }
                out.writeShort(encoded.length);
                out.write(encoded);
                out.flush();
            }
        } catch (SocketTimeoutException e) {
            // 读空闲超时：对端静默消失或半开连接，回收以释放连接计数
        } catch (IOException e) {
            // 连接异常：关闭
        } finally {
            if (opened) {
                connections.close("TCP");
            }
        }
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
            // 清理路径忽略关闭异常
        }
    }
}