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
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.proxy.concurrent.PredictiveVirtualThreadGuard;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 预测性闸门接入 UDP 数据面后的拒绝路径回归：
 * 第二个查询必须在创建虚拟线程之前被拒绝，并收到 SERVFAIL。
 */
class PredictiveUdpGateTest {

    @Test
    void rejectedQueryGetsServfailWithoutExtraVirtualThread() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                null, null,
                request -> {
                    entered.countDown();
                    try {
                        release.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return CompletableFuture.completedFuture(ResponseFactory.noerror(
                            request.id(),
                            ResponseFactory.a(request.normalizedQname(), 60, "1.2.3.4")));
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
        DnsServerHandler handler = new DnsServerHandler(new DnsjavaCodec(), pipeline);

        try (PredictiveVirtualThreadGuard guard = new PredictiveVirtualThreadGuard(
                1, 1, 8.0, 1, 1, 0, () -> 0)) {
            UdpDnsProxyServer server = new UdpDnsProxyServer(
                    new InetSocketAddress("127.0.0.1", 0), handler, guard);
            server.start();
            try (DatagramSocket client = new DatagramSocket()) {
                client.setSoTimeout(3_000);
                InetSocketAddress address = server.localAddress();

                Message first = buildQuery("first.example.");
                send(client, address, first);
                assertTrue(entered.await(2, TimeUnit.SECONDS), "首个查询应进入流水线");
                assertEquals(1, guard.activeVirtualThreads(), "首个查询占用唯一许可");

                Message second = buildQuery("second.example.");
                send(client, address, second);
                Message rejected = new Message(receive(client));
                assertEquals(Rcode.SERVFAIL, rejected.getHeader().getRcode(),
                        "闸门拒绝必须回 SERVFAIL");
                assertEquals(second.getHeader().getID(), rejected.getHeader().getID(),
                        "SERVFAIL 必须复用原查询 ID");
                assertEquals(1, guard.rejectedTasks(), "拒绝计数应为 1");
                assertEquals(1, guard.activeVirtualThreads(),
                        "被拒绝任务不得创建额外虚拟线程，活跃数仍为 1");

                release.countDown();
                Message firstResponse = new Message(receive(client));
                assertEquals(Rcode.NOERROR, firstResponse.getHeader().getRcode(),
                        "首个查询释放许可后应正常返回");
            } finally {
                server.stop();
            }
        }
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