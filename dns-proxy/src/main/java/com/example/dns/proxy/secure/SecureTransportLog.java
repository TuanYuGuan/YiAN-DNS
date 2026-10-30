package com.example.dns.proxy.secure;

import io.netty.channel.Channel;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 安全传输连接异常日志：握手失败、ALPN 不匹配、帧/HTTP 解析错误统一记录。
 * 按传输协议做 5 秒窗口限流，避免被扫描器刷屏，同时合并期间被抑制的条数。
 */
final class SecureTransportLog {

    private static final long WINDOW_NANOS = TimeUnit.SECONDS.toNanos(5);
    private static final ConcurrentHashMap<String, Throttle> THROTTLES = new ConcurrentHashMap<>();

    private SecureTransportLog() {
    }

    static void connectionIssue(String transport, Channel channel, Throwable cause) {
        warn(transport, channel, "连接异常 cause=" + describe(cause));
    }

    static void alpnMismatch(String transport, Channel channel, String detail) {
        warn(transport, channel, "ALPN 协商失败: " + detail + "，已关闭连接");
    }

    static void protocolViolation(String transport, Channel channel, String message) {
        warn(transport, channel, "协议违规: " + message);
    }

    private static void warn(String transport, Channel channel, String message) {
        Throttle throttle = THROTTLES.computeIfAbsent(transport, key -> new Throttle());
        long now = System.nanoTime();
        long windowStart = throttle.windowStart.get();
        if (now - windowStart >= WINDOW_NANOS && throttle.windowStart.compareAndSet(windowStart, now)) {
            long suppressed = throttle.suppressed.getAndSet(0);
            System.err.println("[WARN] " + transport + " " + message
                    + " client=" + remoteAddress(channel)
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