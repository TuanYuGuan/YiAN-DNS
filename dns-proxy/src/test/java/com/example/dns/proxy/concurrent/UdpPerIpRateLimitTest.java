/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of the Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.proxy.concurrent;

import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.proxy.DnsHandlerPipeline;
import com.example.dns.proxy.DnsServerHandler;
import com.example.dns.proxy.UdpDnsProxyServer;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

import java.lang.management.ManagementFactory;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * P1-15 UDP 出口按源 IP 令牌桶限速回归（单元 + UDP 数据面集成）。
 *
 * <p>覆盖：单源判定/耗尽、时间推进补充恢复、多源隔离、空闲桶淘汰、
 * 超限 fail-closed 拒绝新源、关闭态零状态零计数、性能软上界（10M 判定 &lt;5s）、
 * 稳态零分配证据、真实 UDP 耗尽→SERVFAIL、关闭态 UDP 全过。</p>
 *
 * <p>红线：不触碰泰勒闸门/SWRR/缓存 TTL/1D-CNN——限速器为独立判定单元，
 * 集成用例仅验证 acceptLoop 判定点（泰勒闸门之前）的准入与拒绝语义。</p>
 */
class UdpPerIpRateLimitTest {

    // ==================== 单元：判定 / 补充 / 隔离 ====================

    @Test
    void singleSourceExhaustionAndCounter() {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        long[] now = {0L};
        PerIpRateLimiter limiter = new PerIpRateLimiter(metrics, () -> true);
        limiter.setNanoClock(() -> now[0]);
        limiter.setThresholds(2, 2);
        InetSocketAddress source = new InetSocketAddress("10.1.2.3", 53);

        assertTrue(limiter.tryAcquire(source), "第 1 包放行");
        assertTrue(limiter.tryAcquire(source), "第 2 包放行（容量耗尽前最后一枚）");
        assertFalse(limiter.tryAcquire(source), "第 3 包必须拒绝");
        assertFalse(limiter.tryAcquire(source), "持续拒绝");
        assertEquals(1, limiter.bucketCount(), "仅单源单桶");
        assertEquals(2, metrics.getCounterValue(PerIpRateLimiter.RATE_LIMITED_COUNTER),
                "每次拒绝递增 dns.query.rate_limited");
    }

    @Test
    void timeAdvanceRefillsTokens() {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        long[] now = {0L};
        PerIpRateLimiter limiter = new PerIpRateLimiter(metrics, () -> true);
        limiter.setNanoClock(() -> now[0]);
        limiter.setThresholds(2, 2);
        InetSocketAddress source = new InetSocketAddress("10.2.3.4", 53);

        assertTrue(limiter.tryAcquire(source));
        assertTrue(limiter.tryAcquire(source));
        assertFalse(limiter.tryAcquire(source), "耗尽拒绝");

        now[0] += 500_000_000L;   // 0.5s × 2/s = 1 token
        assertTrue(limiter.tryAcquire(source), "时间推进补充 1 枚后应恢复放行");

        now[0] += 1_000_000_000L; // 1s × 2/s = 2 token（补满封顶）
        assertTrue(limiter.tryAcquire(source));
        assertTrue(limiter.tryAcquire(source));
        assertFalse(limiter.tryAcquire(source), "再次耗尽");
        assertEquals(2, metrics.getCounterValue(PerIpRateLimiter.RATE_LIMITED_COUNTER),
                "两次拒绝各递增一次（耗尽 + 补充后再耗尽）");
    }

    @Test
    void multiSourceIsolation() {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        long[] now = {0L};
        PerIpRateLimiter limiter = new PerIpRateLimiter(metrics, () -> true);
        limiter.setNanoClock(() -> now[0]);
        limiter.setThresholds(1, 1);
        InetSocketAddress sourceA = new InetSocketAddress("10.3.4.5", 53);
        InetSocketAddress sourceB = new InetSocketAddress("10.3.4.6", 53);

        assertTrue(limiter.tryAcquire(sourceA));
        assertFalse(limiter.tryAcquire(sourceA), "A 耗尽");
        assertTrue(limiter.tryAcquire(sourceB), "B 不受 A 耗尽影响（源隔离）");
        assertFalse(limiter.tryAcquire(sourceA), "A 仍耗尽");
        assertEquals(2, limiter.bucketCount(), "A/B 各自独立桶");
        assertEquals(2, metrics.getCounterValue(PerIpRateLimiter.RATE_LIMITED_COUNTER));
    }

    // ==================== 单元：无界防护（淘汰 / fail-closed） ====================

    @Test
    void idleFullBucketsEvictedOnOverflow() {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        long[] now = {0L};
        PerIpRateLimiter limiter = new PerIpRateLimiter(metrics, () -> true);
        limiter.setNanoClock(() -> now[0]);
        for (int i = 0; i < PerIpRateLimiter.DEFAULT_MAX_BUCKETS; i++) {
            limiter.tryAcquire(ipSource(i));
        }
        assertEquals(PerIpRateLimiter.DEFAULT_MAX_BUCKETS, limiter.bucketCount(),
                "恰好填满桶上限");

        now[0] += 6L * 60_000_000_000L;   // 6 分钟 ≥ 5 分钟空闲阈值
        assertTrue(limiter.tryAcquire(ipSource(PerIpRateLimiter.DEFAULT_MAX_BUCKETS)),
                "全扫淘汰空闲满令牌桶后新源应放行");
        assertEquals(1, limiter.bucketCount(), "旧桶全部淘汰、仅存新桶");
        assertEquals(0, metrics.getCounterValue(PerIpRateLimiter.RATE_LIMITED_COUNTER),
                "淘汰放行不计拒绝");
    }

    @Test
    void overflowWithoutIdleRejectsNewSourceFailClosed() {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        long[] now = {0L};
        PerIpRateLimiter limiter = new PerIpRateLimiter(metrics, () -> true);
        limiter.setNanoClock(() -> now[0]);
        for (int i = 0; i < PerIpRateLimiter.DEFAULT_MAX_BUCKETS; i++) {
            limiter.tryAcquire(ipSource(i));
        }
        // 不推进时钟：桶不满足空闲条件，淘汰无回收
        assertFalse(limiter.tryAcquire(ipSource(PerIpRateLimiter.DEFAULT_MAX_BUCKETS)),
                "超限且不可淘汰必须拒绝新源（内存保护 fail-closed）");
        assertEquals(PerIpRateLimiter.DEFAULT_MAX_BUCKETS, limiter.bucketCount(),
                "被拒绝的新桶回滚，不突破上限");
        assertEquals(1, metrics.getCounterValue(PerIpRateLimiter.RATE_LIMITED_COUNTER));
    }

    // ==================== 单元：开关关闭态（P1 全局约束） ====================

    @Test
    void disabledStateZeroStateZeroCount() {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        long[] now = {0L};
        PerIpRateLimiter limiter = new PerIpRateLimiter(metrics, () -> false);
        limiter.setNanoClock(() -> now[0]);
        limiter.setThresholds(1, 1);   // 阈值压到最低：开启态必拒，关闭态必须全过
        InetSocketAddress source = new InetSocketAddress("10.9.9.9", 53);

        for (int i = 0; i < 100; i++) {
            assertTrue(limiter.tryAcquire(source), "关闭态恒放行");
        }
        assertEquals(0, limiter.bucketCount(), "关闭态零桶状态读写");
        assertEquals(0, metrics.getCounterValue(PerIpRateLimiter.RATE_LIMITED_COUNTER),
                "关闭态零计数");
        now[0] += 6L * 60_000_000_000L;
        assertTrue(limiter.tryAcquire(source), "关闭态热开关回拨后仍放行");
        assertEquals(0, limiter.bucketCount(), "关闭态始终零桶");
    }

    // ==================== 单元：性能软上界 + 零分配 ====================

    @Test
    void sustainedTenMillionTryAcquireUnderFiveSeconds() {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        PerIpRateLimiter limiter = new PerIpRateLimiter(metrics, () -> true);
        limiter.setThresholds(1, 1);
        InetSocketAddress source = new InetSocketAddress("10.8.8.8", 53);
        // 预热建桶并触发分层编译
        for (int i = 0; i < 200_000; i++) {
            limiter.tryAcquire(source);
        }
        long start = System.nanoTime();
        for (int i = 0; i < 10_000_000; i++) {
            limiter.tryAcquire(source);
        }
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        assertTrue(elapsedMs < 5_000L,
                "10M 次稳态判定应 <5s（热路径 O(1) 整数运算），实测 " + elapsedMs + "ms");
    }

    @Test
    void steadyStateTryAcquireNearZeroAllocation() {
        com.sun.management.ThreadMXBean bean =
                (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        assumeTrue(bean.isThreadAllocatedMemorySupported()
                        && bean.isThreadAllocatedMemoryEnabled(),
                "JVM 未开启线程分配计量，跳过零分配证据");
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        PerIpRateLimiter limiter = new PerIpRateLimiter(metrics, () -> true);
        limiter.setThresholds(1, 1);
        InetSocketAddress source = new InetSocketAddress("10.7.7.7", 53);
        // 预热：建桶 + 触发 C2 编译（分配归入测量前）
        for (int i = 0; i < 300_000; i++) {
            limiter.tryAcquire(source);
        }
        long threadId = Thread.currentThread().threadId();
        long before = bean.getThreadAllocatedBytes(threadId);
        for (int i = 0; i < 1_000_000; i++) {
            limiter.tryAcquire(source);
        }
        long after = bean.getThreadAllocatedBytes(threadId);
        long bytesPerOp = Math.max(0L, after - before) / 1_000_000L;
        assertTrue(bytesPerOp <= 16L,
                "稳态判定应近零分配（getHostString 复用/CHM get/整数 refill），"
                        + "实测 " + bytesPerOp + " B/op");
    }

    // ==================== 集成：UDP 数据面 ====================

    @Test
    void udpExhaustionRespondsServfail() throws Exception {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        UdpDnsProxyServer server = new UdpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), noopHandler(metrics));
        PerIpRateLimiter limiter = new PerIpRateLimiter(metrics, () -> true);
        limiter.setThresholds(1, 1);   // rate=1/s、capacity=1：第 2 包（毫秒级间隔）必拒
        server.setRateLimiter(limiter);
        server.start();
        try (DatagramSocket client = new DatagramSocket()) {
            client.setSoTimeout(3_000);
            InetSocketAddress address = server.localAddress();

            Message first = buildQuery("first.example.");
            send(client, address, first);
            Message ok = new Message(receive(client));
            assertEquals(Rcode.NOERROR, ok.getHeader().getRcode(),
                    "首包未耗尽，应正常应答");

            Message second = buildQuery("second.example.");
            send(client, address, second);
            Message limited = new Message(receive(client));
            assertEquals(Rcode.SERVFAIL, limited.getHeader().getRcode(),
                    "耗尽拒绝必须回 SERVFAIL");
            assertEquals(second.getHeader().getID(), limited.getHeader().getID(),
                    "SERVFAIL 必须复用原查询 ID");
            assertEquals(1, metrics.getCounterValue(PerIpRateLimiter.RATE_LIMITED_COUNTER),
                    "拒绝计入 dns.query.rate_limited");
        } finally {
            server.stop();
        }
    }

    @Test
    void udpDisabledPassesAllQueriesWithZeroState() throws Exception {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        UdpDnsProxyServer server = new UdpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), noopHandler(metrics));
        PerIpRateLimiter limiter = new PerIpRateLimiter(metrics, () -> false);
        limiter.setThresholds(1, 1);   // 开启态必拒的阈值：关闭态必须全过
        server.setRateLimiter(limiter);
        server.start();
        try (DatagramSocket client = new DatagramSocket()) {
            client.setSoTimeout(3_000);
            InetSocketAddress address = server.localAddress();
            for (int i = 0; i < 3; i++) {
                Message query = buildQuery("q" + i + ".example.");
                send(client, address, query);
                Message response = new Message(receive(client));
                assertEquals(Rcode.NOERROR, response.getHeader().getRcode(),
                        "关闭态第 " + (i + 1) + " 包必须正常应答");
            }
            assertEquals(0, metrics.getCounterValue(PerIpRateLimiter.RATE_LIMITED_COUNTER),
                    "关闭态零计数");
            assertEquals(0, limiter.bucketCount(), "关闭态零桶状态读写");
        } finally {
            server.stop();
        }
    }

    // ==================== 夹具 ====================

    private static DnsServerHandler noopHandler(InMemoryMetricsRegistry metrics) {
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                null, null,
                request -> CompletableFuture.completedFuture(ResponseFactory.noerror(
                        request.id(),
                        ResponseFactory.a(request.normalizedQname(), 60, "1.2.3.4"))),
                List.of(), List.of(), null, metrics);
        return new DnsServerHandler(new DnsjavaCodec(), pipeline);
    }

    private static InetSocketAddress ipSource(int index) {
        // 10.x.y.z 无类地址字面量（JDK 直接解析数字形式，不触发 DNS 查询）
        return new InetSocketAddress("10." + ((index >>> 16) & 0xFF) + "."
                + ((index >>> 8) & 0xFF) + "." + (index & 0xFF), 53);
    }

    private static void send(DatagramSocket client, InetSocketAddress address, Message query)
            throws Exception {
        byte[] wire = query.toWire();
        client.send(new DatagramPacket(wire, wire.length, address));
    }

    private static byte[] receive(DatagramSocket client) throws Exception {
        byte[] buffer = new byte[4096];
        DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
        client.receive(packet);
        return java.util.Arrays.copyOf(packet.getData(), packet.getLength());
    }

    private static Message buildQuery(String qname) throws Exception {
        Record question = Record.newRecord(Name.fromConstantString(qname), Type.A, DClass.IN);
        return Message.newQuery(question);
    }
}