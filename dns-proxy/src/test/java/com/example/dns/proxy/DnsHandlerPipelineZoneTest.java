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
import com.example.dns.core.exchange.DnsExchange;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 流水线插入点：本地 Zone 命中必须在上游转发之前返回，并保留 AA=1。 */
class DnsHandlerPipelineZoneTest {

    private static DnsRequest request() {
        return new DnsRequest("7", "192.168.1.5", "www.example.com.",
                RecordType.A, true, System.currentTimeMillis(), new byte[0]);
    }

    private static DnsExchange exchange(DnsRequest request) {
        return new DnsExchange(request, new InetSocketAddress("192.168.1.5", 5353));
    }

    private static DnsHandlerPipeline pipeline(AtomicInteger upstreamCalls,
                                               DnsResponse upstreamResponse) {
        return new DnsHandlerPipeline(null, null,
                request -> {
                    upstreamCalls.incrementAndGet();
                    return CompletableFuture.completedFuture(upstreamResponse);
                },
                List.of(), List.of(), null, new InMemoryMetricsRegistry());
    }

    @Test
    void Zone命中直接返回且不调用上游() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = pipeline(upstreamCalls,
                ResponseFactory.noerror("7", ResponseFactory.a("www.example.com", 60, "8.8.8.8")));
        pipeline.setZoneResolver(request -> Optional.of(new DnsResponse(
                request.id(), DnsErrorCode.NOERROR,
                List.of(ResponseFactory.a("www.example.com", 60, "192.0.2.10")),
                false, null, 0, true)));

        DnsResponse response = pipeline.handle(exchange(request()))
                .toCompletableFuture().join();

        assertEquals(0, upstreamCalls.get(), "命中本地 Zone 后不得进入上游/Split DNS");
        assertTrue(response.authoritative());
        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertEquals("192.0.2.10", response.answers().get(0).value());
    }

    @Test
    void Zone未命中走上游且AA为0() {
        AtomicInteger upstreamCalls = new AtomicInteger();
        DnsHandlerPipeline pipeline = pipeline(upstreamCalls,
                ResponseFactory.noerror("7", ResponseFactory.a("www.example.com", 60, "8.8.8.8")));
        pipeline.setZoneResolver(request -> Optional.empty());

        DnsResponse response = pipeline.handle(exchange(request()))
                .toCompletableFuture().join();

        assertEquals(1, upstreamCalls.get());
        assertFalse(response.authoritative());
        assertEquals("8.8.8.8", response.answers().get(0).value());
    }
}