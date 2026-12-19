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

import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.proxy.concurrent.PredictiveVirtualThreadGuard;

import org.xbill.DNS.Flags;
import org.xbill.DNS.Header;
import org.xbill.DNS.Message;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.Section;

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
 *
 * <p><b>UDP 响应截断（RFC 1035 §4.1.1 / RFC 6891 §6.1.2）：</b>回写前按
 * {@link #truncateForUdp(byte[], byte[])} 校验报文长度——客户端未携带 EDNS0 时
 * 上限 512 字节，携带 EDNS0 时上限为其声明的 payload size；超限时置位
 * {@code Flags.TC} 并剥离 Answer/Authority 段（保留 Question 与 OPT），
 * 提示客户端改走 TCP 重查。仅作用于 UDP 出口，TCP/DoT/DoH/DoQ 不受影响。</p>
 */
public final class UdpDnsProxyServer implements DnsProxyServer {

    /**
     * 拒绝日志节流间隔：热路径上的每次拒绝只做一次无锁 {@code incrementAndGet()}，
     * 仅当累计计数递增到 10_000 的整数倍时才同步写一次 stderr，
     * 防止洪峰下同步日志把云服务器系统盘 I/O 打满。
     */
    private static final long REJECTED_LOG_INTERVAL = 10_000L;

    /**
     * 经典 DNS UDP 单报文上限（RFC 1035 §2.3.4 / §4.2.1）：客户端未携带 EDNS0
     * 时应答超过该长度必须置 TC=1（RFC 6891 §6.1.2 同口径）。
     */
    static final int UDP_MAX_MESSAGE = 512;

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final PredictiveVirtualThreadGuard guard;
    /** UDP 数据面闸门拒绝累计计数（无锁，热路径只递增）。 */
    private final AtomicLong rejectedQueries = new AtomicLong();
    /** P1-15 按源 IP 令牌桶限速器（null=不启用，兼容旧装配/测试）。 */
    private volatile com.example.dns.proxy.concurrent.PerIpRateLimiter rateLimiter;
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
     * P1-15：注入按源 IP 限速器（构造签名不变，既有测试零适配；null=不启用）。
     * 判定发生在 acceptLoop、泰勒闸门 tryAcquire 之前——两者互不读写对方状态。
     */
    public void setRateLimiter(com.example.dns.proxy.concurrent.PerIpRateLimiter limiter) {
        this.rateLimiter = limiter;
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
            // P1-15 按源 IP 令牌桶准入（判定在泰勒闸门之前、互不写入对方状态）：
            // O(1) 无锁无分配；拒绝=复用既有 rejectWithServfail 快速失败（不建虚拟
            // 线程、不进流水线、固定小包回写不放大上游），计数 dns.query.rate_limited
            com.example.dns.proxy.concurrent.PerIpRateLimiter limiter = this.rateLimiter;
            if (limiter != null && !limiter.tryAcquire(client)) {
                rejectWithServfail(payload, client);
                continue;
            }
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
        byte[] wire = truncateForUdp(encoded, payload);
        if (wire == null || !running || socket.isClosed()) {
            return;
        }
        try {
            DatagramPacket out = new DatagramPacket(wire, wire.length, client);
            socket.send(out);
        } catch (IOException e) {
            // 回写失败（客户端不可达等）：忽略
        }
    }

    /**
     * RFC 1035 §4.1.1 / RFC 6891 §6.1.2 的 UDP 出口长度守卫。
     *
     * <p>规则：</p>
     * <ul>
     *   <li>应答 {@code <= 512} 字节：原样返回（经典 DNS 单包上限，无需处理）；</li>
     *   <li>应答 {@code > 512} 且原始查询未携带 EDNS0（或 payload size 声明
     *       {@code <= 512}）：上限按 512 处理；</li>
     *   <li>查询携带 EDNS0 且声明 {@code > 512}：上限按声明值处理；</li>
     *   <li>应答超过上限：通过 {@code header.setFlag(Flags.TC)} 按位置位截断标志
     *       （不重建 Header，QR/RD/AA/RA 等既有标志零破坏），并剥离 Answer/Authority
     *       段记录，保留 Question 与 OPT（EDNS），压缩后回发；客户端收到 TC=1 后
     *       按 RFC 1035 §4.2.1 改走 TCP 重查。</li>
     * </ul>
     *
     * <p>极端情形兜底：剥离后若 Question 本身仍超过上限（owner 名接近 255 字节
     * 上限的畸形查询），退化为仅含 12 字节头的最小 TC 应答，保证客户端始终能
     * 收到明确的"请走 TCP"信号而不是超时。</p>
     *
     * <p>包级可见以便 dns-proxy 模块内单元测试直接覆盖各分支。</p>
     *
     * @param encoded       流水线编码出的完整应答报文
     * @param originalQuery 客户端原始查询报文（用于探测 EDNS0 payload size）
     * @return 实际回写的报文；入参非法时原样返回
     */
    static byte[] truncateForUdp(byte[] encoded, byte[] originalQuery) {
        if (encoded == null || encoded.length <= UDP_MAX_MESSAGE) {
            return encoded;
        }
        int limit = UDP_MAX_MESSAGE;
        if (originalQuery != null) {
            try {
                OPTRecord opt = new Message(originalQuery).getOPT();
                if (opt != null) {
                    // 与 DnsjavaCodec 的 EDNS0 协商口径一致：payload 取客户端声明值
                    // 钳制到 [512, 4096]，防声明 65535 诱导巨型 UDP 报文（IP 分片）
                    limit = Math.min(
                            Math.max(opt.getPayloadSize(), UDP_MAX_MESSAGE),
                            DnsjavaCodec.MAX_EDNS_PAYLOAD);
                }
            } catch (IOException | RuntimeException ignored) {
                // 查询报文无法回读（理论不可达，decodeQuery 已验证过）：按无 EDNS 的 512 上限处理
            }
        }
        if (encoded.length <= limit) {
            return encoded;
        }
        try {
            Message response = new Message(encoded);
            Header header = response.getHeader();
            // dnsjava 原生按位操作：只置 TC 位，QR/RD/AA/RA/rcode 等全部保留
            header.setFlag(Flags.TC);
            response.removeAllRecords(Section.ANSWER);
            response.removeAllRecords(Section.AUTHORITY);
            byte[] truncated = response.toWire();
            return truncated.length <= limit ? truncated : headerOnlyTruncated(header);
        } catch (IOException e) {
            // 应答 wire 无法回读（理论不可达）：宁可回发超长原报文，也不能静默丢包
            return encoded;
        }
    }

    /** 极端兜底：仅 12 字节头的最小 TC 应答（保留 ID/AA/rcode 与 TC=1）。 */
    private static byte[] headerOnlyTruncated(Header source) {
        Message minimal = new Message(source.getID());
        Header header = minimal.getHeader();
        header.setFlag(Flags.QR);
        header.setFlag(Flags.TC);
        if (source.getFlag(Flags.AA)) {
            header.setFlag(Flags.AA);
        }
        header.setRcode(source.getRcode());
        return minimal.toWire();
    }
}