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

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.core.codec.DnsCodec;
import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * UDP 响应截断（TC=1）回归测试：40 条 A 记录组包超过 512 字节时，
 * 经典客户端（无 EDNS0）必须收到 TC=1 且剥离 Answer 的应答（提示其改走 TCP），
 * 声明了大 payload size 的 EDNS0 客户端必须收到完整应答，且其他标志位零破坏。
 */
class UdpDnsProxyServerTruncationTest {

    private static final Name BULK_NAME = nameUnchecked("bulk.example.com.");

    /** 40 条 A 记录的权威应答 wire：约 680 字节，超过经典 UDP 512 上限。 */
    private static byte[] oversizedResponse() throws IOException {
        return oversizedResponse(40);
    }

    /**
     * N 条 A 记录的权威应答 wire：每条压缩后约 17 字节，用于构造不同体积的
     * 超限报文（40 条 ≈ 680B 超 512 上限；320 条 ≈ 5.5KB 超 EDNS 4096 钳制上限）。
     */
    private static byte[] oversizedResponse(int answerCount) throws IOException {
        Message resp = new Message(0x1234);
        resp.getHeader().setFlag(Flags.QR);
        resp.getHeader().setFlag(Flags.RD);
        resp.addRecord(Record.newRecord(BULK_NAME, Type.A, DClass.IN), Section.QUESTION);
        for (int i = 0; i < answerCount; i++) {
            resp.addRecord(new ARecord(BULK_NAME, DClass.IN, 300,
                    InetAddress.getByAddress(new byte[] {(byte) 192, 0,
                            (byte) ((i >> 8) & 0xFF), (byte) (i & 0xFF)})),
                    Section.ANSWER);
        }
        return resp.toWire();
    }

    private static byte[] plainQuery() throws IOException {
        return Message.newQuery(Record.newRecord(BULK_NAME, Type.A, DClass.IN)).toWire();
    }

    private static byte[] ednsQuery(int payloadSize) throws IOException {
        Message query = Message.newQuery(Record.newRecord(BULK_NAME, Type.A, DClass.IN));
        query.addRecord(new OPTRecord(payloadSize, Rcode.NOERROR, 0), Section.ADDITIONAL);
        return query.toWire();
    }

    private static Name nameUnchecked(String value) {
        try {
            return Name.fromString(value);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Message parseWire(byte[] wire) throws IOException {
        return new Message(wire);
    }

    // Test scenario: 673 字节应答 + 无 EDNS0 查询 → TC=1、Answer 清空、Question 保留、长度 ≤512
    @Test
    void oversizedResponseWithoutEdnsIsTruncatedWithTc() throws Exception {
        byte[] encoded = oversizedResponse();
        assertTrue(encoded.length > 512, "前置条件：40 条 A 记录应答必须超过 512 字节");

        byte[] truncated = UdpDnsProxyServer.truncateForUdp(encoded, plainQuery());

        assertTrue(truncated.length <= UdpDnsProxyServer.UDP_MAX_MESSAGE,
                "截断后报文必须压缩到 512 字节以内: " + truncated.length);
        Message resp = parseWire(truncated);
        assertTrue(resp.getHeader().getFlag(Flags.TC), "截断标志必须置位（TC=1）");
        assertTrue(resp.getHeader().getFlag(Flags.QR), "QR 标志不得被破坏");
        assertTrue(resp.getHeader().getFlag(Flags.RD), "RD 标志不得被破坏");
        assertEquals(0, resp.getHeader().getCount(Section.ANSWER), "Answer 段必须清空");
        assertEquals(1, resp.getHeader().getCount(Section.QUESTION), "Question 段必须保留");
        assertEquals(0x1234, resp.getHeader().getID(), "事务 ID 必须保留");
    }

    // Test scenario: 客户端声明 EDNS0 payload 4096 → 673 字节应答原样通过、TC=0
    @Test
    void oversizedResponseWithLargeEdnsPayloadPassesThrough() throws Exception {
        byte[] encoded = oversizedResponse();

        byte[] wire = UdpDnsProxyServer.truncateForUdp(encoded, ednsQuery(4096));

        assertSame(encoded, wire, "未超限应答必须原样返回");
        Message resp = parseWire(wire);
        assertFalse(resp.getHeader().getFlag(Flags.TC), "EDNS0 大包不得被截断");
        assertEquals(40, resp.getHeader().getCount(Section.ANSWER), "40 条 A 记录必须完整");
    }

    // Test scenario: 客户端声明 EDNS0 payload 600 < 报文长 → 按 600 上限截断
    @Test
    void oversizedResponseWithSmallEdnsPayloadIsTruncated() throws Exception {
        byte[] encoded = oversizedResponse();

        byte[] wire = UdpDnsProxyServer.truncateForUdp(encoded, ednsQuery(600));

        assertTrue(wire.length <= 600, "截断后报文不得超过客户端声明的 payload size: "
                + wire.length);
        assertTrue(parseWire(wire).getHeader().getFlag(Flags.TC), "超过声明上限必须置 TC=1");
    }

    // Test scenario: 客户端声明 EDNS 8192 → 协商钳制到 4096 上限，5.5KB 报文仍截断（防 IP 分片）
    @Test
    void oversizedResponseClampedToNegotiatedEdnsLimit() throws Exception {
        byte[] encoded = oversizedResponse(320);
        assertTrue(encoded.length > DnsjavaCodec.MAX_EDNS_PAYLOAD,
                "前置条件：320 条 A 记录应答必须超过 4096 字节协商上限: " + encoded.length);

        byte[] wire = UdpDnsProxyServer.truncateForUdp(encoded, ednsQuery(8192));

        assertTrue(wire.length <= DnsjavaCodec.MAX_EDNS_PAYLOAD,
                "超过协商钳制上限 4096 必须截断: " + wire.length);
        assertTrue(parseWire(wire).getHeader().getFlag(Flags.TC),
                "超过钳制上限必须置 TC=1（客户端声明 8192 也不得发巨型 UDP）");
    }

    // Test scenario: 512 字节以内的应答一律原样返回（零开销路径）
    @Test
    void smallResponsePassesThroughUntouched() throws Exception {
        byte[] encoded = parseWire(plainQuery()).toWire();

        assertSame(encoded, UdpDnsProxyServer.truncateForUdp(encoded, plainQuery()),
                "512 字节以内不应做任何改写");
    }

    // Test scenario: 端到端——真实 UDP 端口回写超长应答时经典客户端收到 TC=1
    @Test
    void udpServerTruncatesOversizedReplyForClassicClient() throws Exception {
        byte[] encoded = oversizedResponse();
        UdpDnsProxyServer server = startServer(encoded);
        try {
            try (DatagramSocket client = new DatagramSocket()) {
                client.setSoTimeout(3_000);
                byte[] query = plainQuery();
                client.send(new DatagramPacket(query, query.length, server.localAddress()));

                byte[] buffer = new byte[65535];
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                client.receive(packet);
                byte[] wire = Arrays.copyOf(packet.getData(), packet.getLength());

                assertTrue(wire.length <= UdpDnsProxyServer.UDP_MAX_MESSAGE,
                        "UDP 回写必须截断到 512 字节以内: " + wire.length);
                assertTrue(parseWire(wire).getHeader().getFlag(Flags.TC),
                        "UDP 回写超长应答必须置 TC=1");
            }
        } finally {
            server.stop();
        }
    }

    // Test scenario: 端到端——EDNS0 payload 4096 客户端收到完整 40 条 A 且 TC=0
    @Test
    void udpServerPassesOversizedReplyForEdnsClient() throws Exception {
        byte[] encoded = oversizedResponse();
        UdpDnsProxyServer server = startServer(encoded);
        try {
            try (DatagramSocket client = new DatagramSocket()) {
                client.setSoTimeout(3_000);
                byte[] query = ednsQuery(4096);
                client.send(new DatagramPacket(query, query.length, server.localAddress()));

                byte[] buffer = new byte[65535];
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                client.receive(packet);
                byte[] wire = Arrays.copyOf(packet.getData(), packet.getLength());

                Message resp = parseWire(wire);
                assertFalse(resp.getHeader().getFlag(Flags.TC), "EDNS0 客户端不应收到 TC");
                assertEquals(40, resp.getHeader().getCount(Section.ANSWER),
                        "EDNS0 客户端必须收到完整 40 条 A 记录");
            }
        } finally {
            server.stop();
        }
    }

    /** 与 TcpDnsProxyServerTest 同款最小可控 handler：encodeResponse 返回固定的超长 wire。 */
    private static UdpDnsProxyServer startServer(byte[] encodedResponse) throws IOException {
        DnsCodec codec = new DnsCodec() {
            @Override
            public DnsRequest decodeQuery(byte[] packet, String clientAddress,
                                          long receivedAtEpochMs) {
                return new DnsRequest("req-1", clientAddress, "bulk.example.com",
                        RecordType.A, true, receivedAtEpochMs, packet);
            }

            @Override
            public byte[] encodeResponse(DnsResponse response, byte[] originalQuery) {
                return encodedResponse.clone();
            }
        };
        Function<DnsRequest, CompletionStage<DnsResponse>> resolver = request ->
                CompletableFuture.completedFuture(
                        DnsResponse.error(request.id(), DnsErrorCode.NOERROR));
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                null, null, resolver, List.of(), List.of(), null,
                new InMemoryMetricsRegistry());
        UdpDnsProxyServer server = new UdpDnsProxyServer(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0),
                new DnsServerHandler(codec, pipeline));
        server.start();
        assertNotNull(server.localAddress(), "启动后必须暴露真实监听地址");
        return server;
    }
}
