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

package com.example.dns.proxy.secure;

import io.netty.channel.Channel;
import io.netty.handler.ssl.SslHandler;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLSession;
import java.nio.channels.ClosedChannelException;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 安全传输连接异常日志：握手失败、ALPN 不匹配、帧/HTTP 解析错误统一记录。
 * 按传输协议做 5 秒窗口限流，避免被扫描器刷屏，同时合并期间被抑制的条数。
 * 特殊处理：
 * <ul>
 *   <li>{@link ClosedChannelException}：通道已关闭后的残留写，属于正常网络现象，完全静默；</li>
 *   <li>“failure when writing TLS control frames”：降为 DEBUG（需 -Ddns.tls.debug=true），并附带客户端 SNI。</li>
 * </ul>
 */
final class SecureTransportLog {

    private static final long WINDOW_NANOS = TimeUnit.SECONDS.toNanos(5);
    private static final ConcurrentHashMap<String, Throttle> THROTTLES = new ConcurrentHashMap<>();
    private static final boolean DEBUG_ENABLED = Boolean.getBoolean("dns.tls.debug");
    private static final String TLS_CONTROL_FRAME_FAILURE = "failure when writing tls control frames";

    private SecureTransportLog() {
    }

    static void connectionIssue(String transport, Channel channel, Throwable cause) {
        if (isClosedChannel(cause)) {
            // 通道关闭后的写残留：不打印、不告警
            return;
        }
        if (isTlsControlFrameFailure(cause)) {
            debug(transport, channel, "TLS 控制帧写入失败（对端可能已 RST） cause=" + describe(cause));
            return;
        }
        warn(transport, channel, "连接异常 cause=" + describe(cause));
    }

    static void alpnMismatch(String transport, Channel channel, String detail) {
        warn(transport, channel, "ALPN 协商失败: " + detail + "，已关闭连接");
    }

    static void protocolViolation(String transport, Channel channel, String message) {
        warn(transport, channel, "协议违规: " + message);
    }

    /** 是否为通道关闭后的残留异常（含 cause 链）。 */
    static boolean isClosedChannel(Throwable cause) {
        for (Throwable current = cause; current != null; current = current.getCause()) {
            if (current instanceof ClosedChannelException) {
                return true;
            }
        }
        return false;
    }

    /** 是否为写 TLS 控制帧失败（含 cause 链）。 */
    static boolean isTlsControlFrameFailure(Throwable cause) {
        for (Throwable current = cause; current != null; current = current.getCause()) {
            String message = current.getMessage();
            if (message != null
                    && message.toLowerCase(Locale.ROOT).contains(TLS_CONTROL_FRAME_FAILURE)) {
                return true;
            }
        }
        return false;
    }

    /** 读取客户端 SNI：优先握手 session，其次已完成 session；无 SNI 返回 "none"。 */
    static String sni(Channel channel) {
        if (channel == null) {
            return "unknown";
        }
        SslHandler sslHandler = channel.pipeline().get(SslHandler.class);
        if (sslHandler == null) {
            return "unknown";
        }
        try {
            SSLSession session = sslHandler.engine().getHandshakeSession();
            if (session == null) {
                session = sslHandler.engine().getSession();
            }
            if (session instanceof ExtendedSSLSession extended) {
                List<SNIServerName> names = extended.getRequestedServerNames();
                for (SNIServerName name : names) {
                    if (name instanceof SNIHostName hostName) {
                        return hostName.getAsciiName();
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // 会话尚未建立或 JDK 实现不支持，按无 SNI 处理
        }
        return "none";
    }

    private static void warn(String transport, Channel channel, String message) {
        log(System.err, "[WARN] ", transport, channel, message, "");
    }

    private static void debug(String transport, Channel channel, String message) {
        if (!DEBUG_ENABLED) {
            return;
        }
        log(System.out, "[DEBUG] ", transport, channel, message, " sni=" + sni(channel));
    }

    private static void log(java.io.PrintStream stream, String level, String transport,
                            Channel channel, String message, String extra) {
        Throttle throttle = THROTTLES.computeIfAbsent(transport, key -> new Throttle());
        long now = System.nanoTime();
        long windowStart = throttle.windowStart.get();
        if (now - windowStart >= WINDOW_NANOS && throttle.windowStart.compareAndSet(windowStart, now)) {
            long suppressed = throttle.suppressed.getAndSet(0);
            stream.println(level + transport + " " + message
                    + " client=" + remoteAddress(channel) + extra
                    + (suppressed > 0 ? "（5 秒内已合并 " + suppressed + " 条同类告警）" : ""));
            return;
        }
        throttle.suppressed.incrementAndGet();
    }

    private static String remoteAddress(Channel channel) {
        if (channel == null || channel.remoteAddress() == null) {
            return "unknown";
        }
        return String.valueOf(channel.remoteAddress());
    }

    private static String describe(Throwable cause) {
        if (cause == null) {
            return "unknown";
        }
        String message = cause.getMessage();
        return message == null || message.isBlank()
                ? cause.getClass().getSimpleName()
                : cause.getClass().getSimpleName() + ": " + message;
    }

    private static final class Throttle {

        // 初始窗口起点回拨一个窗口，保证同类异常的首条记录立即输出
        private final AtomicLong windowStart = new AtomicLong(System.nanoTime() - WINDOW_NANOS);
        private final AtomicLong suppressed = new AtomicLong();
    }
}