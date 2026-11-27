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

import com.example.dns.proxy.concurrent.PredictiveVirtualThreadGuard;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicLong;

/**
 * UDP 监听：接收查询报文，交给 DnsServerHandler 完成
 * 解析 → DnsExchange 流水线 → 编码，再回写到来源地址。
 * 每个查询在独立虚拟线程中处理；注入预测性闸门后，先取得许可再创建虚拟线程，
 * 许可不足时立即回写 SERVFAIL，绝不先创建线程再拒绝。
 */
public final class UdpDnsProxyServer implements DnsProxyServer {

    /**
     * 拒绝日志节流间隔：热路径上的每次拒绝只做一次无锁 {@code incrementAndGet()}，
     * 仅当累计计数递增到 10_000 的整数倍时才同步写一次 stderr，
     * 防止洪峰下同步日志把云服务器系统盘 I/O 打满。
     */
    private static final long REJECTED_LOG_INTERVAL = 10_000L;

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final PredictiveVirtualThreadGuard guard;
    /** UDP 数据面闸门拒绝累计计数（无锁，热路径只递增）。 */
    private final AtomicLong rejectedQueries = new AtomicLong();
    private volatile boolean running;
    private DatagramSocket socket;
    private Thread acceptThread;

    public UdpDnsProxyServer(InetSocketAddress bindAddress, DnsServerHandler handler) {
        this(bindAddress, handler, null);
    }

    /**
     * @param guard 全局预测性闸门；传 null 时保持旧的“每查询无限虚拟线程”行为（测试/嵌入兼容）
     */
    public UdpDnsProxyServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                             PredictiveVirtualThreadGuard guard) {
        this.bindAddress = bindAddress;
        this.handler = handler;
        this.guard = guard;
    }

    /**
     * 打开 UDP 套接字：IPv6（含 {@code ::} 通配）时由 {@link ListenBinding}
     * 拆为“unbound 创建 → IPV6_V6ONLY=false → bind”三步（DatagramSocket 构造即绑定，
     * 双栈选项必须先进 socket 再 bind 才对 Windows 生效）；IPv4 路径保持原有
     * {@code new DatagramSocket(bindAddress)} 行为零变化。
     */
    @Override
    public void start() throws IOException {
        socket = ListenBinding.openDatagramSocket(bindAddress);
        running = true;
        acceptThread = Thread.ofVirtual().name("dns-udp-accept").start(this::acceptLoop);
    }

    @Override
    public void stop() {
        running = false;
        if (socket != null && !socket.isClosed()) {
            socket.close();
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
        return socket == null ? bindAddress : (InetSocketAddress) socket.getLocalSocketAddress();
    }

    private void acceptLoop() {
        byte[] buffer = new byte[4096];
        while (running && !socket.isClosed()) {
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                socket.receive(packet);
            } catch (IOException e) {
                if (running) {
                    continue;
                }
                break;
            }
            byte[] payload = Arrays.copyOfRange(
                    packet.getData(), packet.getOffset(), packet.getOffset() + packet.getLength());
            InetSocketAddress client = (InetSocketAddress) packet.getSocketAddress();
            if (guard != null) {
                try {
                    // 关键顺序：tryAcquire 成功后才由 Guard 创建虚拟线程。
                    guard.executeTask(() -> handle(payload, client));
                } catch (RejectedExecutionException rejected) {
                    logRejectionThrottled(rejected);
                    rejectWithServfail(payload, client);
                }
            } else {
                Thread.ofVirtual().name("dns-udp-query").start(() -> handle(payload, client));
            }
        }
    }

    /**
     * 拒绝日志节流：无锁累计计数，每达到 {@value #REJECTED_LOG_INTERVAL} 次才同步写一条 WARN。
     * {@code incrementAndGet()} 返回值全局唯一，并发下也不会出现同阈值重复打印。
     */
    private void logRejectionThrottled(RejectedExecutionException rejected) {
        long total = rejectedQueries.incrementAndGet();
        if (total % REJECTED_LOG_INTERVAL == 0L) {
            System.err.println("[WARN] UDP 预测性闸门已累计拒绝 " + total
                    + " 个请求，最后一次原因: " + rejected.getMessage());
        }
    }

    /**
     * 闸门拒绝路径：在 UDP accept 线程内直接编码 SERVFAIL 并回写，不创建虚拟线程、不进入流水线。
     */
    private void rejectWithServfail(byte[] payload, InetSocketAddress client) {
        if (!running || socket == null || socket.isClosed()) {
            return;
        }
        byte[] encoded = handler.servfail(payload);
        if (encoded == null || encoded.length == 0) {
            return;
        }
        try {
            socket.send(new DatagramPacket(encoded, encoded.length, client));
        } catch (IOException e) {
            // 回写失败（客户端不可达/套接字已关闭）：忽略，拒绝已计入 Guard 统计
        }
    }

    private void handle(byte[] payload, InetSocketAddress client) {
        byte[] encoded = handler.process(payload, client, "UDP");
        if (encoded == null || !running || socket.isClosed()) {
            return;
        }
        try {
            DatagramPacket out = new DatagramPacket(encoded, encoded.length, client);
            socket.send(out);
        } catch (IOException e) {
            // 回写失败（客户端不可达等）：忽略
        }
    }
}