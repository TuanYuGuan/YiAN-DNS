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

package com.example.dns.proxy.yianlink;

import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.proxy.ListenBinding;
import com.example.dns.upstream.transport.YiANLinkCrypto;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * YiAN-Link 私有应用层传输服务（纯 JDK，java.net + 虚拟线程）。
 *
 * <p>职责边界：只做「读帧 → 解密 → 交给 {@link YiANLinkHandler} → 加密回包」，
 * 不承担任何 DNS 解析、缓存、过滤等业务逻辑。</p>
 *
 * <p>并发模型：Accept 循环跑在一条虚拟线程上，每个客户端连接再开一条虚拟线程，
 * 连接内按请求-响应串行处理（客户端通过多连接池轮询规避队头阻塞）。</p>
 *
 * <p>容错：解密失败/非法帧长立即断开当前连接；时间戳超差的帧静默丢弃并继续读下一帧；
 * 业务返回 null 时不回包但连接保持。</p>
 *
 * <p>连接计数：注入 {@link ConnectionsTracker} 时按键 "YIANLINK" 追踪真实 TCP 活跃连接数
 * （accept 时 open、连接结束时 close），与 TCP/DoT/DoH 共用同一份快照。</p>
 */
public final class YiANLinkServer implements AutoCloseable {

    /** 活跃连接追踪协议键：全大写无连字符，与查询计数键 dns.protocol{YIANLINK} 口径一致。 */
    public static final String PROTOCOL = "YIANLINK";

    public static final int DEFAULT_READ_TIMEOUT_MILLIS = 60_000;

    private static final int MIN_FRAME_BODY_BYTES = YiANLinkCrypto.IV_LENGTH + YiANLinkCrypto.TAG_BITS / 8;

    private final InetSocketAddress bindAddress;
    private final byte[] psk;
    private final YiANLinkHandler handler;
    private final ConnectionsTracker connections;
    private final int readTimeoutMillis;
    private final Set<Socket> clients = ConcurrentHashMap.newKeySet();
    private final AtomicBoolean running = new AtomicBoolean();
    private final AtomicLong connectionSequence = new AtomicLong();

    private volatile ServerSocket serverSocket;

    public YiANLinkServer(InetSocketAddress bindAddress, byte[] psk, YiANLinkHandler handler) {
        this(bindAddress, psk, handler, null);
    }

    /** connections 为可选的活跃连接追踪器；传 null 时不计数（行为与注入前完全一致）。 */
    public YiANLinkServer(InetSocketAddress bindAddress, byte[] psk, YiANLinkHandler handler,
                          ConnectionsTracker connections) {
        this(bindAddress, psk, handler, connections, DEFAULT_READ_TIMEOUT_MILLIS);
    }

    /** readTimeoutMillis 为单次读帧超时，超时即回收连接，用于清理静默消失的半开连接。 */
    public YiANLinkServer(InetSocketAddress bindAddress, byte[] psk, YiANLinkHandler handler,
                          ConnectionsTracker connections, int readTimeoutMillis) {
        this.bindAddress = Objects.requireNonNull(bindAddress, "bindAddress");
        this.handler = Objects.requireNonNull(handler, "handler");
        if (psk == null || psk.length != YiANLinkCrypto.PSK_LENGTH) {
            throw new IllegalArgumentException("PSK 必须为 256 位（32 字节）原始密钥");
        }
        if (readTimeoutMillis <= 0) {
            throw new IllegalArgumentException("读超时必须大于 0 毫秒");
        }
        this.psk = psk.clone();
        this.connections = connections;
        this.readTimeoutMillis = readTimeoutMillis;
    }

    /** 绑定端口并启动虚拟线程 Accept 循环（非阻塞调用方线程）。 */
    public synchronized void start() throws IOException {
        if (!running.compareAndSet(false, true)) {
            throw new IllegalStateException("YiAN-Link 服务已启动");
        }
        ServerSocket socket = new ServerSocket();
        try {
            socket.setReuseAddress(true);
            // IPv6 绑定时 bind 前开启双栈（与 TCP/UDP 口径一致），IPv4 不设置任何选项
            ListenBinding.prepareServerSocket(socket, bindAddress);
            socket.bind(bindAddress);
        } catch (IOException e) {
            running.set(false);
            try {
                socket.close();
            } catch (IOException ignored) {
                // 绑定失败时忽略关闭异常
            }
            throw e;
        }
        serverSocket = socket;
        Thread.ofVirtual().name("yianlink-accept").start(this::acceptLoop);
        System.out.println("[YiANLink] 私有传输服务已启动: " + localAddress());
    }

    private void acceptLoop() {
        ServerSocket socket = serverSocket;
        while (running.get() && socket != null && !socket.isClosed()) {
            try {
                Socket client = socket.accept();
                clients.add(client);
                long id = connectionSequence.incrementAndGet();
                try {
                    Thread.ofVirtual().name("yianlink-conn-" + id).start(() -> handleConnection(client, id));
                } catch (RuntimeException | Error e) {
                    clients.remove(client);
                    closeQuietly(client);
                    if (running.get()) {
                        System.err.println("[WARN] YiAN-Link 无法启动连接线程 #" + id + ": " + e.getMessage());
                    }
                }
            } catch (SocketException e) {
                if (running.get()) {
                    System.err.println("[WARN] YiAN-Link accept 异常: " + e.getMessage());
                }
                return;
            } catch (IOException e) {
                if (running.get()) {
                    System.err.println("[WARN] YiAN-Link accept 异常: " + e.getMessage());
                }
                return;
            }
        }
    }

    private void handleConnection(Socket client, long id) {
        try (client) {
            if (connections != null) {
                connections.open(PROTOCOL);
            }
            client.setTcpNoDelay(true);
            client.setSoTimeout(readTimeoutMillis);
            InetSocketAddress clientIp = remoteAddress(client);
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();
            byte[] lengthBuffer = new byte[4];
            while (running.get() && !client.isClosed()) {
                if (!readFully(in, lengthBuffer)) {
                    return;
                }
                int bodyLength = readInt(lengthBuffer, 0);
                if (bodyLength < MIN_FRAME_BODY_BYTES || bodyLength > YiANLinkCrypto.MAX_FRAME_BODY_BYTES) {
                    System.err.println("[WARN] YiAN-Link 非法帧长 " + bodyLength + "，断开连接 #" + id);
                    return;
                }
                byte[] packet = new byte[4 + bodyLength];
                System.arraycopy(lengthBuffer, 0, packet, 0, 4);
                if (!readFully(in, packet, 4, bodyLength)) {
                    return;
                }

                YiANLinkCrypto.DecryptedFrame frame;
                try {
                    frame = YiANLinkCrypto.decryptFrame(packet, psk);
                } catch (YiANLinkCrypto.CryptoException e) {
                    System.err.println("[WARN] YiAN-Link 解密失败，断开连接 #" + id + ": " + e.getMessage());
                    return;
                }
                if (frame == null) {
                    // 时间戳偏差超限：静默丢弃该帧，继续读下一个包
                    continue;
                }

                byte[] response;
                try {
                    response = handler.onDnsPayloadReceived(frame.payload(), clientIp);
                } catch (RuntimeException e) {
                    System.err.println("[WARN] YiAN-Link 业务处理异常 #" + id + ": " + e.getMessage());
                    continue;
                }
                if (response == null) {
                    // 业务链路主动丢弃，不回包但保持连接
                    continue;
                }

                byte[] reply = YiANLinkCrypto.encrypt(response, frame.streamId(), psk);
                out.write(reply);
                out.flush();
            }
        } catch (SocketTimeoutException e) {
            // 读空闲超时：对端已静默消失或池连接空闲，回收以释放连接计数
        } catch (SocketException e) {
            // stop() 关闭连接或客户端主动断开，属正常路径
        } catch (IOException e) {
            if (running.get()) {
                System.err.println("[WARN] YiAN-Link 连接异常 #" + id + ": " + e.getMessage());
            }
        } finally {
            clients.remove(client);
            if (connections != null) {
                connections.close(PROTOCOL);
            }
        }
    }

    /** 取真实 TCP 对端地址；JDK Socket 正常返回 InetSocketAddress，异常实现回退 IP+端口。 */
    private static InetSocketAddress remoteAddress(Socket client) {
        SocketAddress address = client.getRemoteSocketAddress();
        if (address instanceof InetSocketAddress inet) {
            return inet;
        }
        return new InetSocketAddress(client.getInetAddress(), client.getPort());
    }

    private static boolean readFully(InputStream in, byte[] buffer) throws IOException {
        return readFully(in, buffer, 0, buffer.length);
    }

    private static boolean readFully(InputStream in, byte[] buffer, int offset, int length) throws IOException {
        int read = 0;
        while (read < length) {
            int count = in.read(buffer, offset + read, length - read);
            if (count < 0) {
                return false;
            }
            read += count;
        }
        return true;
    }

    private static int readInt(byte[] in, int offset) {
        return ((in[offset] & 0xFF) << 24) | ((in[offset + 1] & 0xFF) << 16)
                | ((in[offset + 2] & 0xFF) << 8) | (in[offset + 3] & 0xFF);
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
            // 清理路径忽略关闭异常
        }
    }

    public InetSocketAddress localAddress() {
        ServerSocket socket = serverSocket;
        if (socket == null || socket.isClosed()) {
            return null;
        }
        return new InetSocketAddress(socket.getInetAddress(), socket.getLocalPort());
    }

    public boolean isRunning() {
        return running.get();
    }

    /** 与 close() 等价，供网关按 start/stop 语义调用。 */
    public void stop() {
        close();
    }

    /** 幂等关闭：先停 Accept，再关闭全部在途连接，确保端口立即可复用。 */
    @Override
    public synchronized void close() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        ServerSocket socket = serverSocket;
        serverSocket = null;
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // 关闭监听失败不影响后续连接清理
            }
        }
        for (Socket client : clients) {
            try {
                client.close();
            } catch (IOException ignored) {
                // 单个连接关闭失败不影响其他连接
            }
        }
        clients.clear();
        System.out.println("[YiANLink] 私有传输服务已关闭");
    }
}