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
import com.example.dns.core.codec.DnsCodec;
import com.example.dns.core.exchange.DnsExchange;

import java.net.InetSocketAddress;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * UDP/TCP 共用的消息处理器：报文进 → DnsExchange 贯穿流水线 → 报文出。
 * 返回 null 表示该查询被链路丢弃（不回包）。
 */
public final class DnsServerHandler {

    private static final long HANDLER_TIMEOUT_SECONDS = 10;
    static final String ATTR_TRANSPORT_PROTOCOL = "transport.protocol";

    private final DnsCodec codec;
    private final DnsHandlerPipeline pipeline;

    public DnsServerHandler(DnsCodec codec, DnsHandlerPipeline pipeline) {
        this.codec = codec;
        this.pipeline = pipeline;
    }

    public byte[] process(byte[] payload, InetSocketAddress client) {
        return process(payload, client, null);
    }

    /** 携带传输协议（UDP/TCP/DoT/DoH/DoQ）处理：写入 exchange 上下文供指标协议占比打点。 */
    public byte[] process(byte[] payload, InetSocketAddress client, String protocol) {
        DnsRequest request;
        try {
            request = codec.decodeQuery(payload, client.getAddress().getHostAddress(),
                    System.currentTimeMillis());
        } catch (RuntimeException e) {
            return minimalFormerr(payload);
        }
        DnsExchange exchange = new DnsExchange(request, client);
        if (protocol != null && !protocol.isBlank()) {
            exchange.attribute(ATTR_TRANSPORT_PROTOCOL, protocol);
        }
        DnsResponse response;
        try {
            response = pipeline.handle(exchange)
                    .toCompletableFuture()
                    .get(HANDLER_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            return codec.encodeResponse(DnsResponse.error(request.id(),
                    DnsErrorCode.UPSTREAM_TIMEOUT), payload);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (Exception e) {
            return codec.encodeResponse(DnsResponse.error(request.id(),
                    DnsErrorCode.INTERNAL_ERROR), payload);
        }
        if (response == null || exchange.isDropped()) {
            return null;
        }
        return codec.encodeResponse(response, payload);
    }

    private byte[] minimalFormerr(byte[] payload) {
        byte[] head = new byte[12];
        if (payload.length >= 2) {
            head[0] = payload[0];
            head[1] = payload[1];
        }
        head[2] = (byte) 0x81;
        head[3] = (byte) 0x81;
        return head;
    }

    /**
     * 为预测性闸门拒绝路径编码 SERVFAIL 应答（回显原查询 ID/Question/EDNS0）。
     *
     * <p>拒绝发生在创建虚拟线程之前，不进入查询流水线，因此这里独立编码；
     * 原始报文不可解析时回退到 12 字节最小 DNS 头，保证客户端至少收到 SERVFAIL，
     * 不会因闸门拒绝而超时或收到空包。</p>
     *
     * @param payload 原始 DNS 查询报文
     * @return 可直接回写的 SERVFAIL 报文
     */
    public byte[] servfail(byte[] payload) {
        try {
            return codec.encodeResponse(
                    DnsResponse.error("servfail", DnsErrorCode.SERVFAIL), payload);
        } catch (RuntimeException e) {
            return minimalServfail(payload);
        }
    }

    private static byte[] minimalServfail(byte[] payload) {
        byte[] head = new byte[12];
        if (payload != null && payload.length >= 2) {
            head[0] = payload[0];
            head[1] = payload[1];
        }
        head[2] = (byte) 0x81; // QR=1, RD=1
        head[3] = (byte) 0x82; // RA=1, RCODE=SERVFAIL(2)
        return head;
    }
}