/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

import java.util.function.LongSupplier;

/**
 * 纯 Java 21 实现的无依赖令牌桶（累积量整形，防止突发写入把 SQLite 写线程压垮）。
 *
 * <p><b>数学思想</b>：令牌以固定速率线性累积（对时间的积分），容量为上限；每次更新
 * 物化表前尝试取走 1 个令牌（{@link #tryAcquire()}）。桶满后多余令牌溢出丢弃，桶空时
 * 新的更新直接被拒绝——即对写入速率做「整形」，把瞬时突发削平到可持续速率。</p>
 *
 * <p><b>非阻塞</b>：{@code tryAcquire()} 永不等待；取不到立即返回 {@code false}，调用方
 * 丢弃该次物化更新（明细日志落盘不受影响）。时间源可注入，便于单测确定性验证补充速率。</p>
 */
final class TokenBucket {

    /** 默认容量：可吸收的瞬时突发次数。 */
    static final long DEFAULT_CAPACITY = 5_000L;
    /** 默认令牌生成速率（个/秒）。 */
    static final double DEFAULT_REFILL_PER_SECOND = 1_000.0d;

    private final long capacity;
    private final double refillPerNano;
    private final LongSupplier nanoClock;

    private double tokens;
    private long lastRefillNano;
    private long acquired;
    private long rejected;

    TokenBucket() {
        this(DEFAULT_CAPACITY, DEFAULT_REFILL_PER_SECOND);
    }

    TokenBucket(long capacity, double refillPerSecond) {
        this(capacity, refillPerSecond, System::nanoTime);
    }

    /**
     * 可注入时间源构造（测试用）。
     *
     * @param capacity        容量（下限 1）
     * @param refillPerSecond 每秒补充令牌数（可 0，表示不补充）
     * @param nanoClock       单调纳秒时钟（如 {@code System::nanoTime}）
     */
    TokenBucket(long capacity, double refillPerSecond, LongSupplier nanoClock) {
        this.capacity = Math.max(1L, capacity);
        this.refillPerNano = Math.max(0.0d, refillPerSecond) / 1_000_000_000.0d;
        this.nanoClock = nanoClock;
        this.tokens = this.capacity;
        this.lastRefillNano = nanoClock.getAsLong();
    }

    /**
     * 尝试获取 1 个令牌（非阻塞，线程安全）。
     *
     * @return true 获取成功，可执行物化更新；false 桶空被限流
     */
    synchronized boolean tryAcquire() {
        long now = nanoClock.getAsLong();
        long elapsed = now - lastRefillNano;
        if (elapsed > 0L) {
            if (refillPerNano > 0.0d) {
                tokens = Math.min(capacity, tokens + elapsed * refillPerNano);
            }
            lastRefillNano = now;
        }
        if (tokens >= 1.0d) {
            tokens -= 1.0d;
            acquired++;
            return true;
        }
        rejected++;
        return false;
    }

    /** 累计成功获取次数（诊断/测试）。 */
    synchronized long acquiredCount() {
        return acquired;
    }

    /** 累计被限流拒绝次数（诊断/测试）。 */
    synchronized long rejectedCount() {
        return rejected;
    }

    /** 当前可用令牌数（诊断/测试）。 */
    synchronized double availableTokens() {
        return tokens;
    }
}