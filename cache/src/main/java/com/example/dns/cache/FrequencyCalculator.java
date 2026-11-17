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

/**
 * 频率动态 TTL 的纯函数计算器：倍率、绝对安全边界、用户边界与开启条件。
 * 所有方法无状态、线程安全，便于单测与复用。
 */
public final class FrequencyCalculator {

    /** 频率倍率下限：f=0 时取 2/3，冷域名缩短 TTL，加快失效周转。 */
    public static final double MULT_MIN = 2.0 / 3.0;

    /** 频率倍率上限：f→∞ 时取 1.75；标定依据为热点域名 TTL 放大的上限，避免长期不复核上游。 */
    public static final double MULT_MAX = 1.75;

    /** 频率半饱和点默认值：f=k 时倍率恰为中值 1.2083；100 次访问对应典型热点域名的分钟级热度。 */
    public static final int DEFAULT_K = 100;

    /** 绝对 TTL 下限 10s：低于此值的缓存收益不足以抵消抖动与回源压力。 */
    public static final long MIN_SAFE_TTL_SECONDS = 10;

    /** 绝对 TTL 上限 86400s（1 天）：DNS 缓存行业实践上限，防止过期数据长期驻留。 */
    public static final long MAX_SAFE_TTL_SECONDS = 86400;

    /** 动态浮动要求的最小缓存时间下限：低于 30s 时用户边界与安全下限冲突，浮动无意义。 */
    public static final long MIN_DYNAMIC_MIN_CACHE_TIME_SECONDS = 30;

    /** 动态浮动要求的最大缓存时间上限：与绝对安全上限一致。 */
    public static final long MAX_DYNAMIC_MAX_CACHE_TIME_SECONDS = 86400;

    private FrequencyCalculator() {
    }

    /**
     * 动态浮动开启条件，必须全部满足：
     * minCacheTime==0 或 >=30；maxCacheTime==0 或 <=86400；两者均>0 时 min<=max。
     */
    public static boolean dynamicEnabled(long minCacheTime, long maxCacheTime) {
        if (minCacheTime != 0 && minCacheTime < MIN_DYNAMIC_MIN_CACHE_TIME_SECONDS) {
            return false;
        }
        if (maxCacheTime != 0
                && (maxCacheTime < 0 || maxCacheTime > MAX_DYNAMIC_MAX_CACHE_TIME_SECONDS)) {
            return false;
        }
        return minCacheTime <= 0 || maxCacheTime <= 0 || minCacheTime <= maxCacheTime;
    }

    /**
     * mult(f) = 2/3 + (1.75-2/3)·f/(f+k)，f=0→2/3，f→∞→1.75。
     * NaN 视为 0；正无穷直接取上限倍率，负无穷/负数取下限倍率，避免 NaN 进入 TTL 计算。
     */
    public static double multiplier(double frequency, int k) {
        if (k <= 0) {
            throw new IllegalArgumentException("frequencyK 必须为正数");
        }
        if (Double.isNaN(frequency)) {
            return MULT_MIN;
        }
        if (frequency == Double.POSITIVE_INFINITY) {
            return MULT_MAX;
        }
        if (frequency <= 0.0) {
            return MULT_MIN;
        }
        return MULT_MIN + (MULT_MAX - MULT_MIN) * (frequency / (frequency + k));
    }

    /** 倍率对 f 的导数上界：d mult/df = (MULT_MAX-MULT_MIN)·k/(f+k)^2，在 f=0 取最大值。 */
    public static double maxMultiplierSlope(int k) {
        if (k <= 0) {
            throw new IllegalArgumentException("frequencyK 必须为正数");
        }
        return (MULT_MAX - MULT_MIN) / k;
    }

    /**
     * ttlDyn = round(ttlBase · mult(f))，并夹到绝对安全区间 [10, 86400]。
     * 先做有限性与区间拦截，再执行 Math.round，避免依赖尾部 clamp 兜底超大 double。
     */
    public static long dynamicTtlSeconds(long ttlBaseSeconds, double frequency, int k) {
        if (ttlBaseSeconds <= 0) {
            return MIN_SAFE_TTL_SECONDS;
        }
        double raw = ttlBaseSeconds * multiplier(frequency, k);
        if (!Double.isFinite(raw)) {
            return MAX_SAFE_TTL_SECONDS;
        }
        if (raw >= MAX_SAFE_TTL_SECONDS) {
            return MAX_SAFE_TTL_SECONDS;
        }
        if (raw <= MIN_SAFE_TTL_SECONDS) {
            return MIN_SAFE_TTL_SECONDS;
        }
        return clampToSafeBounds(Math.round(raw));
    }

    /** 绝对安全边界 clamp(ttl, 10, 86400)。 */
    public static long clampToSafeBounds(long ttlSeconds) {
        return Math.max(MIN_SAFE_TTL_SECONDS, Math.min(MAX_SAFE_TTL_SECONDS, ttlSeconds));
    }

    /** 用户边界：先按 maxCacheTime 截断，再按 minCacheTime 提升；0 表示不限制。 */
    public static long applyUserBounds(long ttlSeconds, long minCacheTime, long maxCacheTime) {
        long ttl = ttlSeconds;
        if (maxCacheTime > 0) {
            ttl = Math.min(ttl, maxCacheTime);
        }
        if (minCacheTime > 0) {
            ttl = Math.max(ttl, minCacheTime);
        }
        return ttl;
    }

    /** 传统逻辑（浮动关闭）：ttlBase 先绝对 clamp，再应用用户 min/max。 */
    public static long traditionalTtlSeconds(long ttlBaseSeconds, long minCacheTime,
                                              long maxCacheTime) {
        return applyUserBounds(clampToSafeBounds(ttlBaseSeconds), minCacheTime, maxCacheTime);
    }
}