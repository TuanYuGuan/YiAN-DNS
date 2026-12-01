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

import com.example.dns.config.DnsConfig;
import com.example.dns.metrics.ConnectionsTracker;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * TCP 监听：RFC 1035 两字节长度前缀分帧，单连接可连续处理多个查询。
 * 每个连接在独立虚拟线程中处理，与 UDP 共用 DnsServerHandler。
 *
 * <p><b>Slowloris 防御（双窗口状态机，任务红线"绝不 Thread.sleep 轮询"）：</b></p>
 * <ul>
 *   <li><b>REQUEST 窗口（server.maxRequestTime，默认 10 秒）</b>：连接建立后的首个
 *       报文、以及任一报文的 payload 读取阶段，必须在该绝对时限内读完，否则判定
 *       慢速攻击强制断开（{@code setSoTimeout} 到点抛 {@link SocketTimeoutException}，
 *       以死线时间判定区分空闲与慢速攻击）；</li>
 *   <li><b>IDLE 窗口（30 秒 Keep-Alive）</b>：完整请求处理完毕后恢复空闲上限——
 *       正常客户端的 Keep-Alive 复用不受 10 秒绝对时限误杀；半截长度前缀同样
 *       落入 IDLE 窗口 30 秒兜底（每 25 秒发 1 字节无法续命，到点必断）；</li>
 *   <li><b>连接准入闸门</b>：{@link ConnectionGuard} 单 IP/全局并发限流，
 *       超限连接在进入下游计数前直接拒绝。</li>
 * </ul>
 */
public final class TcpDnsProxyServer implements DnsProxyServer {

    private static final int MAX_MESSAGE_LENGTH = 65_535;
    /** Keep-Alive 空闲上限（毫秒）：完整报文之间的静默等待，超时回收连接。 */
    private static final int IDLE_TIMEOUT_MS = 30_000;

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final ConnectionsTracker connections;
    /** 绝对存活时间（秒，server.maxRequestTime，默认 10）：报文阶段必须在该时限内读完。 */
    private final int maxRequestSeconds;
    /** 连接准入闸门（单 IP/全局并发限流）；null 时跳过频控（测试/嵌入兼容）。 */
    private final ConnectionGuard connectionGuard;
    private final AtomicInteger connectionCount = new AtomicInteger();
    private volatile boolean running;
    private ServerSocket serverSocket;
    private Thread acceptThread;

    public TcpDnsProxyServer(InetSocketAddress bindAddress, DnsServerHandler handler) {
        this(bindAddress, handler, null);
    }

    public TcpDnsProxyServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                             ConnectionsTracker connections) {
        this(bindAddress, handler, connections,
                DnsConfig.ServerConfig.DEFAULT_MAX_REQUEST_TIME_SECONDS, null);
    }

    /**
     * Slowloris 防御全参构造器：绝对存活时间 + 连接准入闸门。
     *
     * @param maxRequestSeconds 绝对存活时间（秒）；非正数回退默认 10 秒
     * @param connectionGuard   连接准入闸门；null 时跳过频控
     */
    public TcpDnsProxyServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                             ConnectionsTracker connections, int maxRequestSeconds,
                             ConnectionGuard connectionGuard) {
        this.bindAddress = bindAddress;
        this.handler = handler;
        this.connections = connections;
        this.maxRequestSeconds = maxRequestSeconds <= 0
                ? DnsConfig.ServerConfig.DEFAULT_MAX_REQUEST_TIME_SECONDS : maxRequestSeconds;
        this.connectionGuard = connectionGuard;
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
        boolean accepted = false;
        String clientIp = null;
        try (socket) {
            InetSocketAddress client = (InetSocketAddress) socket.getRemoteSocketAddress();
            clientIp = client == null || client.getAddress() == null
                    ? null : client.getAddress().getHostAddress();
            if (connectionGuard != null) {
                // 连接准入闸门：单 IP/全局超限直接拒绝（下游 connections.open 不执行，计数不被污染）
                if (!connectionGuard.tryAccept(clientIp == null ? "unknown" : clientIp, "TCP")) {
                    return;
                }
                accepted = true;
            }
            if (connections != null) {
                connections.open("TCP");
                opened = true;
            }
            // BufferedInputStream：字节级死线读（见 readByteGuarded）依赖逐字节 read，
            // 缓冲命中时无系统调用，正常报文（≤512B）零额外开销
            DataInputStream in = new DataInputStream(
                    new java.io.BufferedInputStream(socket.getInputStream(), 16 * 1024));
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            // 建连后的首个报文处于 REQUEST 绝对窗口（10s）：连了不发/半截前缀均受限
            long readDeadlineNanos = requestDeadlineNanos();
            boolean requestWindow = true;
            socket.setSoTimeout(soTimeout(readDeadlineNanos));
            while (running && !socket.isClosed()) {
                int length;
                try {
                    // 长度前缀两字节逐字节受死线约束（MiMO 修复：per-read soTimeout 语义下
                    // readUnsignedShort 内部的两次单字节读每次都在窗口内返回，无法表达绝对死线）
                    int hi = readByteGuarded(in, socket, readDeadlineNanos);
                    int lo = readByteGuarded(in, socket, readDeadlineNanos);
                    length = (hi << 8) | lo;
                } catch (SocketTimeoutException e) {
                    onReadTimeout(requestWindow, clientIp);
                    break;
                }
                if (length == 0 || length > MAX_MESSAGE_LENGTH) {
                    break;
                }
                byte[] payload;
                try {
                    // payload 逐字节受死线约束：每次 read 前重算剩余死线并动态设置
                    // soTimeout（任务强约束：绝不在循环外设一次就完事——旧实现 readFully
                    // 只在 payload 开始时设一次 soTimeout，攻击者每 3s 送 1 字节即可
                    // 让每次单字节读都在窗口内返回，绝对死线形同虚设、无限续命）
                    payload = new byte[length];
                    for (int i = 0; i < length; i++) {
                        payload[i] = (byte) readByteGuarded(in, socket, readDeadlineNanos);
                    }
                } catch (SocketTimeoutException e) {
                    onReadTimeout(requestWindow, clientIp);
                    break;
                }
                // 完整报文收齐：切回 IDLE 窗口（30s Keep-Alive），绝对时限不误杀空闲复用；
                // 下一报文的长度前缀与 payload 同样逐字节受该 IDLE 死线约束（每字节 read
                // 前重算剩余），静默/慢速拖拽到点必然被回收，不再存在任何续命路径
                requestWindow = false;
                readDeadlineNanos = idleDeadlineNanos();
                socket.setSoTimeout(soTimeout(readDeadlineNanos));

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
            if (accepted && connectionGuard != null) {
                connectionGuard.release(clientIp);
            }
        }
    }

    /**
     * 字节级绝对死线读（MiMO 二阶修复核心）：每次 read 之前重新计算剩余绝对死线
     * 时间并动态设置 soTimeout，确保单次读调用的超时绝不会越过绝对死线。
     *
     * <p>为什么必须逐字节：{@code SocketTimeoutException} 是 <b>per-read</b> 语义——
     * 旧实现 {@code readUnsignedShort}/{@code readFully} 内部的多次单字节读只要
     * 每次都在 soTimeout 窗口内返回（攻击者每 3s 送 1 字节），异常就永远不会抛出，
     * 绝对死线形同虚设（红队 PoC 实测 payload 续命 30.1s）。现在每次 read 前重算
     * {@code remaining = deadline - now}：remaining ≤ 0 直接显式抛出超时关闭连接；
     * 否则 setSoTimeout(remaining) 收紧本字节读的等待上限。</p>
     *
     * @return 读到的字节（0-255）
     * @throws EOFException 对端正常关闭（读到流末尾）
     * @throws SocketTimeoutException 绝对死线到点（或单次读超过剩余死线）
     * @throws IOException 其他 IO 异常
     */
    private int readByteGuarded(DataInputStream in, Socket socket, long deadlineNanos)
            throws IOException {
        long remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime());
        if (remainingMs <= 0) {
            // 剩余死线耗尽：不再依赖下一次 read 的 soTimeout 到点，直接判定绝对超时
            throw new SocketTimeoutException("absolute read deadline exceeded");
        }
        socket.setSoTimeout((int) Math.min(IDLE_TIMEOUT_MS, remainingMs));
        int b = in.read();
        if (b < 0) {
            throw new EOFException("client closed connection");
        }
        return b;
    }

    /**
     * REQUEST 窗口死线：当前时刻 + maxRequestTime（绝对存活时间）。
     * 所有 REQUEST 阶段的读操作（长度前缀/payload）共用该死线。
     */
    private long requestDeadlineNanos() {
        return System.nanoTime() + TimeUnit.SECONDS.toNanos(maxRequestSeconds);
    }

    /** IDLE 窗口死线：当前时刻 + 30s Keep-Alive 空闲上限。 */
    private static long idleDeadlineNanos() {
        return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(IDLE_TIMEOUT_MS);
    }

    /** SoTimeout 取「死线剩余时间」与「30s 空闲上限」的较小者，保证窗口到点必然触发。 */
    private static int soTimeout(long deadlineNanos) {
        long remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime());
        return (int) Math.max(1, Math.min(IDLE_TIMEOUT_MS, remainingMs));
    }

    /**
     * 读超时判定：REQUEST 绝对窗口内超时 → 慢速攻击强制断开（WARN + 指标）；
     * IDLE 空闲窗口超时 → 正常静默回收（Keep-Alive 现状语义）。
     * soTimeout 恒取「死线剩余时间」与 30s 的较小者，因此 REQUEST 窗口内
     * 抛出 SocketTimeoutException 即代表死线到点，判定精确无歧义。
     */
    private void onReadTimeout(boolean requestWindow, String clientIp) {
        if (requestWindow && connectionGuard != null) {
            connectionGuard.slowlorisKilled(clientIp, "TCP",
                    maxRequestSeconds + " 秒内未收到完整请求（绝对超时）");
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