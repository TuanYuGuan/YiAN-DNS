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

package com.example.dns.cache;

import com.example.dns.api.DnsResponse;

import java.util.concurrent.atomic.AtomicLong;

/**
 * 频率感知缓存条目：单调时钟绝对过期时间 + 衰减访问分数（仅用于采样淘汰比较）。
 * 访问分数每次命中乘以 0.99 再加 1，稳态上限约 100，避免长期运行后全员计数过高。
 */
final class FrequencyCacheEntry {

    /** 每次命中的访问分数衰减因子：稳态 1/(1-0.99)=100，冷热条目仍可区分。 */
    static final double ACCESS_SCORE_DECAY = 0.99;

    private final DnsResponse response;
    private final long expiresAtNanos;
    private final AtomicLong accessScoreBits;

    FrequencyCacheEntry(DnsResponse response, long expiresAtNanos) {
        this(response, expiresAtNanos, 0.0);
    }

    FrequencyCacheEntry(DnsResponse response, long expiresAtNanos, double initialScore) {
        this.response = response;
        this.expiresAtNanos = expiresAtNanos;
        this.accessScoreBits = new AtomicLong(
                Double.doubleToRawLongBits(Math.max(0.0, initialScore)));
    }

    DnsResponse response() {
        return response;
    }

    long expiresAtNanos() {
        return expiresAtNanos;
    }

    /** 单调时钟差值判断，nanoTime 回绕时仍正确（TTL 远小于 292 年）。 */
    boolean isExpired(long nowNanos) {
        return nowNanos - expiresAtNanos >= 0;
    }

    double accessScore() {
        return Double.longBitsToDouble(accessScoreBits.get());
    }

    long accessCount() {
        return (long) accessScore();
    }

    void recordAccess() {
        while (true) {
            long bits = accessScoreBits.get();
            double current = Double.longBitsToDouble(bits);
            double next = current * ACCESS_SCORE_DECAY + 1.0;
            if (accessScoreBits.compareAndSet(bits, Double.doubleToRawLongBits(next))) {
                return;
            }
        }
    }
}