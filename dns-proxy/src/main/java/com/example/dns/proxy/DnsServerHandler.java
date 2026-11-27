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
import com.example.dns.metrics.performance.FailureKind;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.ErrorLogService;
import com.example.dns.storage.LogLevel;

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
    private final PerformanceMetrics performance;
    /** 错误日志入口（SQLite 启用时由网关注入）：只做阈值判断 + 非阻塞入队。 */
    private volatile ErrorLogService errorLogService;

    public DnsServerHandler(DnsCodec codec, DnsHandlerPipeline pipeline) {
        this(codec, pipeline, null);
    }

    /**
     * @param performance 首页性能指标采集器；为 null 时关闭采集（测试/嵌入场景保持原行为）
     */
    public DnsServerHandler(DnsCodec codec, DnsHandlerPipeline pipeline, PerformanceMetrics performance) {
        this.codec = codec;
        this.pipeline = pipeline;
        this.performance = performance;
    }

    public byte[] process(byte[] payload, InetSocketAddress client) {
        return process(payload, client, null);
    }

    /**
     * 注入错误日志服务（SQLite 启用时由网关调用）；null 表示关闭错误日志采集。
     *
     * @param service 错误日志服务
     */
    public void setErrorLogService(ErrorLogService service) {
        this.errorLogService = service;
    }

    /** 携带传输协议（UDP/TCP/DoT/DoH/DoQ）处理：写入 exchange 上下文供指标协议占比打点。 */
    public byte[] process(byte[] payload, InetSocketAddress client, String protocol) {
        // 性能指标统一从消息处理器入口计时：解码 → 过滤/缓存/上游 → 响应编码，覆盖完整链路。
        // 使用单调纳秒时钟，避免系统时间回拨造成负延迟或分位数错误。
        long startNanos = System.nanoTime();
        // 失败统计必须归属查询入口秒，而不是响应完成秒；否则跨秒时失败数可能
        // 落到分母窗口之外，出现 100.025% 这类分子大于分母的异常值。
        long querySecond = performance == null ? 0L : performance.recordQuery();
        DnsRequest request;
        try {
            request = codec.decodeQuery(payload, client.getAddress().getHostAddress(),
                    System.currentTimeMillis());
        } catch (RuntimeException e) {
            recordError(LogLevel.WARN, "DECODE_ERROR", e,
                    "failed to decode query from " + client);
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
            recordError(LogLevel.ERROR, "UPSTREAM_TIMEOUT", e,
                    "query timed out after " + HANDLER_TIMEOUT_SECONDS + "s: "
                            + request.normalizedQname());
            return finishWire(DnsResponse.error(request.id(), DnsErrorCode.UPSTREAM_TIMEOUT),
                    payload, exchange, startNanos, querySecond);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (Exception e) {
            recordError(LogLevel.ERROR, "INTERNAL_ERROR", e,
                    "pipeline failed: " + request.normalizedQname());
            return finishWire(DnsResponse.error(request.id(), DnsErrorCode.INTERNAL_ERROR),
                    payload, exchange, startNanos, querySecond);
        }
        if (response == null || exchange.isDropped()) {
            // 被链路主动丢弃：不计延迟与失败，但入口查询数已在上面计数。
            return null;
        }
        return finishWire(response, payload, exchange, startNanos, querySecond);
    }

    /**
     * 编码响应并完成性能埋点。计时终点取响应编码完成（socket 写之前一步），
     * 因此各协议的发送实现无需改动；编码耗时通常为微秒级。
     */
    private byte[] finishWire(DnsResponse response, byte[] payload, DnsExchange exchange,
                              long startNanos, long querySecond) {
        byte[] encoded = codec.encodeResponse(response, payload);
        if (performance != null) {
            performance.recordLatency(System.nanoTime() - startNanos,
                    response.fromCache(), response.upstreamAddress());
            // 历史曲线：拦截量只统计黑名单/自定义拦截（ATTR_BLOCKED 仅 BLOCK_NXDOMAIN 置位）；
            // 重写属改写不计拦截，但过滤命中（拦截或重写）均不回源，都不参与缓存命中率统计。
            boolean blocked = exchange != null
                    && Boolean.TRUE.equals(exchange.attribute(DnsHandlerPipeline.ATTR_BLOCKED));
            boolean filterHandled = exchange != null
                    && Boolean.TRUE.equals(exchange.attribute(DnsHandlerPipeline.ATTR_FILTER_BLOCKED));
            if (blocked) {
                performance.recordBlocked();
            } else if (!filterHandled) {
                String upstreamAddress = response.upstreamAddress();
                performance.recordCacheAccess(response.fromCache(),
                        upstreamAddress != null && !upstreamAddress.isBlank());
            }
            FailureKind failure = classifyFailure(response.rcode(), exchange);
            if (failure != null) {
                performance.recordFailure(failure, querySecond);
            }
        }
        return encoded;
    }

    /**
     * 记录一条错误日志：只提取异常类名与短描述，不保存堆栈/请求报文，
     * 由 {@link ErrorLogService} 判断阈值并异步落盘（热路径不阻塞）。
     *
     * @param level     等级
     * @param operation 操作标识（如 DECODE_ERROR）
     * @param error     异常；可为 null
     * @param detail    上下文描述
     */
    private void recordError(LogLevel level, String operation, Throwable error, String detail) {
        ErrorLogService service = errorLogService;
        if (service == null) {
            return;
        }
        String message = operation + ": " + detail
                + (error == null || error.getMessage() == null ? "" : " - " + error.getMessage());
        service.record(level, error == null ? "" : error.getClass().getSimpleName(), message);
    }

    /**
     * 解析失败分类（严格口径）：
     * <ul>
     *   <li>网络层 / 上游失败：SERVFAIL、UPSTREAM_TIMEOUT、UPSTREAM_FAILURE → 计入失败；</li>
     *   <li>REFUSED → 计入失败；</li>
     *   <li>NXDOMAIN → 正常业务响应，仅单列观察，<b>不计入失败</b>；</li>
     *   <li>NOERROR、FORMERR、NOTIMP、INTERNAL_ERROR、CACHE_ERROR 及主动过滤拦截 → 不计入失败。</li>
     * </ul>
     */
    private static FailureKind classifyFailure(DnsErrorCode rcode, DnsExchange exchange) {
        if (exchange != null && Boolean.TRUE.equals(exchange.attribute(DnsHandlerPipeline.ATTR_BLOCKED))) {
            return null;
        }
        return switch (rcode) {
            case SERVFAIL, UPSTREAM_TIMEOUT, UPSTREAM_FAILURE -> FailureKind.UPSTREAM;
            case REFUSED -> FailureKind.REFUSED;
            case NXDOMAIN -> FailureKind.NXDOMAIN;
            default -> null;
        };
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