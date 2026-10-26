package com.example.dns.upstream.health;

import java.util.concurrent.atomic.AtomicInteger;

/**
 * 上游健康跟踪（熔断器）：
 * 连续失败达到 failureThreshold → 熔断 open，cooldown 期间跳过该上游；
 * 冷却期满转 half-open，允许试探请求；成功清零恢复，失败重新熔断。
 */
public final class UpstreamHealth {

    private final int failureThreshold;
    private final long cooldownMs;
    private final AtomicInteger consecutiveFailures = new AtomicInteger();
    private volatile long openUntilEpochMs;

    public UpstreamHealth(int failureThreshold, long cooldownMs) {
        if (failureThreshold <= 0 || cooldownMs <= 0) {
            throw new IllegalArgumentException("failureThreshold/cooldown 必须为正数");
        }
        this.failureThreshold = failureThreshold;
        this.cooldownMs = cooldownMs;
    }

    /** 当前是否允许向该上游发送请求（熔断 open 期间返回 false）。 */
    public boolean allows() {
        long openUntil = openUntilEpochMs;
        if (openUntil == 0 || System.currentTimeMillis() >= openUntil) {
            return true;
        }
        return false;
    }

    public boolean isOpen() {
        return !allows();
    }

    public synchronized void recordSuccess() {
        consecutiveFailures.set(0);
        openUntilEpochMs = 0;
    }

    public synchronized void recordFailure() {
        int failures = consecutiveFailures.incrementAndGet();
        if (failures >= failureThreshold) {
            openUntilEpochMs = System.currentTimeMillis() + cooldownMs;
        }
    }

    public int consecutiveFailures() {
        return consecutiveFailures.get();
    }
}