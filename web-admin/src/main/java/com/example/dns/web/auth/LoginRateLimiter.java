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

package com.example.dns.web.auth;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 登录频控拦截器（防暴力破解，等保 2.0 红线）：同一客户端 IP 在固定窗口内
 * 连续登录失败达到阈值后，后续登录请求直接拒绝（HTTP 429），绝不再触碰
 * PBKDF2 哈希计算——{@link SecurityAuditFilter} 只负责把失败"留痕"，
 * 本类负责把攻击者"挡在门外"，两者互补。
 *
 * <p><b>计数模型：</b>固定窗口 {@code ConcurrentHashMap<String, Bucket>}，
 * 桶内 {@link AtomicInteger} 失败计数 + 窗口起始时间。窗口过期后首次
 * {@link #recordFailure} 自动重置计数（惰性滚动），无需全局扫表。</p>
 *
 * <p><b>白名单防误伤（运维红线）：</b></p>
 * <ul>
 *   <li>回环地址（127.x / ::1）完全豁免——运维本机调试绝不会被自己锁死；</li>
 *   <li>内网/链路本地地址（10.x、192.168.x、172.16-31.x、169.254.x、
 *       fe80::、fc00::/fd00::）阈值放宽 {@value #INTERNAL_MULTIPLIER} 倍——
 *       内网存在 多设备共享出口/脚本误重试 等误伤源，但仍保留硬上限防内网横向爆破。</li>
 * </ul>
 *
 * <p><b>防内存膨胀：</b>拒绝路径不创建桶；后台守护虚拟线程按窗口周期清扫
 * 过期桶；桶数超过 {@value #MAX_TRACKED_IPS} 时整体清空（DDoS 式伪造源
 * 场景宁可重置计数也不允许 OOM）。</p>
 *
 * <p><b>性能契约：</b>全部方法 O(1) 无锁读 + {@code compute} 细粒度桶锁，
 * 不做任何 IO，登录热路径不因频控引入延迟。</p>
 */
public final class LoginRateLimiter {

    /** 外部 IP 触发 429 拦截的失败次数阈值（同一 IP，窗口内）。 */
    public static final int DEFAULT_MAX_FAILURES = 5;
    /** 频控窗口时长（毫秒）：窗口内失败超限即拦截，窗口滚动后重置。 */
    public static final long DEFAULT_WINDOW_MS = 60_000L;
    /** 429 响应 Retry-After 头的值（秒）：客户端建议等待一个完整窗口。 */
    public static final long RETRY_AFTER_SECONDS = DEFAULT_WINDOW_MS / 1_000L;
    /** 内网/链路本地 IP 的阈值放宽倍数（防运维与内网合法用户误伤）。 */
    static final int INTERNAL_MULTIPLIER = 10;
    /** 最多跟踪的 IP 桶数（防内存膨胀硬上限）。 */
    private static final int MAX_TRACKED_IPS = 10_000;
    /** 过期桶清扫周期（毫秒）。 */
    private static final long CLEAN_INTERVAL_MS = 60_000L;

    /** 单 IP 失败桶：窗口内失败计数 + 窗口起始时间（毫秒）。 */
    private static final class Bucket {
        final AtomicInteger failures = new AtomicInteger();
        volatile long windowStartMs;
    }

    private final int maxFailures;
    private final long windowMs;
    /** true 时启用回环/内网豁免与放宽（生产默认）；测试可关闭以验证 429 语义。 */
    private final boolean exemptInternal;
    private final ConcurrentHashMap<String, Bucket> buckets = new ConcurrentHashMap<>();
    private final Thread cleaner;

    /** 生产默认构造：5 次 / 60 秒窗口，启用内网豁免与放宽。 */
    public LoginRateLimiter() {
        this(DEFAULT_MAX_FAILURES, DEFAULT_WINDOW_MS, true);
    }

    /**
     * 完整构造器（测试/调参用）。
     *
     * @param maxFailures    窗口内失败次数阈值（下限 1）
     * @param windowMs       窗口时长毫秒（下限 1000）
     * @param exemptInternal 是否对回环地址豁免、内网地址放宽阈值
     */
    public LoginRateLimiter(int maxFailures, long windowMs, boolean exemptInternal) {
        this.maxFailures = Math.max(1, maxFailures);
        this.windowMs = Math.max(1_000L, windowMs);
        this.exemptInternal = exemptInternal;
        this.cleaner = Thread.ofVirtual().name("login-rate-cleaner").start(this::cleanLoop);
    }

    /**
     * 登录请求准入检查：返回 false 表示该 IP 已超限，调用方必须直接返回
     * 429 并附 {@code Retry-After} 头，绝不再执行密码校验。
     *
     * @param clientIp 客户端 IP（null/空串视为未知来源，按外部 IP 严格限流）
     * @return true 允许继续登录流程；false 已被频控拦截
     */
    public boolean tryAcquire(String clientIp) {
        if (exemptInternal && isLoopback(clientIp)) {
            return true;
        }
        Bucket bucket = buckets.get(clientIp);
        if (bucket == null) {
            return true;
        }
        long now = System.currentTimeMillis();
        if (now - bucket.windowStartMs >= windowMs) {
            // 窗口已滚动：允许本次请求，计数由 recordFailure 惰性重置
            return true;
        }
        return bucket.failures.get() < effectiveLimit(clientIp);
    }

    /**
     * 记录一次登录失败：首败创建桶，窗口过期则重置计数与窗口起点。
     *
     * @param clientIp 客户端 IP
     */
    public void recordFailure(String clientIp) {
        if (exemptInternal && isLoopback(clientIp)) {
            return;
        }
        long now = System.currentTimeMillis();
        if (buckets.size() > MAX_TRACKED_IPS) {
            // 伪造源 IP 扫描风暴的内存兜底：整体重置计数，绝不 OOM
            buckets.clear();
        }
        Bucket bucket = buckets.compute(clientIp, (k, existing) -> {
            if (existing == null) {
                Bucket created = new Bucket();
                created.windowStartMs = now;
                created.failures.set(1);
                return created;
            }
            if (now - existing.windowStartMs >= windowMs) {
                existing.windowStartMs = now;
                existing.failures.set(1);
            } else {
                existing.failures.incrementAndGet();
            }
            return existing;
        });
        // compute 内已更新，此处仅消除编译器空检查歧义
        assert bucket != null;
    }

    /**
     * 登录成功：清除该 IP 的失败计数（合法用户偶尔输错密码不应被历史失败拖累）。
     *
     * @param clientIp 客户端 IP
     */
    public void recordSuccess(String clientIp) {
        buckets.remove(clientIp);
    }

    /** 当前跟踪的 IP 桶数（诊断/测试用）。 */
    public int trackedIpCount() {
        return buckets.size();
    }

    /** 该 IP 的生效阈值：内网放宽 {@value #INTERNAL_MULTIPLIER} 倍，外部 IP 严格阈值。 */
    private int effectiveLimit(String clientIp) {
        return exemptInternal && isInternalAddress(clientIp)
                ? maxFailures * INTERNAL_MULTIPLIER : maxFailures;
    }

    /** 过期桶清扫循环（守护虚拟线程）：按窗口周期移除已滚动出窗口的桶。 */
    private void cleanLoop() {
        while (true) {
            try {
                Thread.sleep(CLEAN_INTERVAL_MS);
            } catch (InterruptedException e) {
                return;
            }
            long now = System.currentTimeMillis();
            buckets.values().removeIf(bucket -> now - bucket.windowStartMs >= windowMs);
        }
    }

    /** 回环地址判定（纯文本前缀，绝不触发 DNS 解析）。 */
    private static boolean isLoopback(String ip) {
        if (ip == null || ip.isBlank()) {
            return false;
        }
        return ip.startsWith("127.") || "::1".equals(ip) || "0:0:0:0:0:0:0:1".equals(ip);
    }

    /**
     * 内网/链路本地地址判定（纯文本前缀，绝不触发 DNS 解析）：
     * IPv4 私网 10/8、172.16-31/12、192.168/16、169.254/16；
     * IPv6 链路本地 fe80::/10 与唯一本地 fc00::/fd00::/7。
     */
    private static boolean isInternalAddress(String ip) {
        if (ip == null || ip.isEmpty()) {
            return false;
        }
        if (ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("169.254.")) {
            return true;
        }
        if (ip.startsWith("172.")) {
            int secondDot = ip.indexOf('.', 4);
            if (secondDot > 0) {
                try {
                    int second = Integer.parseInt(ip.substring(4, secondDot));
                    return second >= 16 && second <= 31;
                } catch (NumberFormatException ignored) {
                    return false;
                }
            }
        }
        String lower = ip.toLowerCase();
        return lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd");
    }

    /**
     * 该来源是否属于内网/回环（与 IP 频控豁免口径一致）。
     * 用户名维度限流复用它：内网/回环来源跳过账号维度限流，避免运维本机/内网共享出口误伤
     * （公网来源仍严格按用户名维度限流）。
     *
     * @param ip 客户端 IP
     * @return true 表示受信任来源（内网/回环）
     */
    public static boolean isTrustedSource(String ip) {
        return isLoopback(ip) || isInternalAddress(ip);
    }
}