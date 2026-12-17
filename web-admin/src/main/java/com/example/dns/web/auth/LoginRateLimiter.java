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

package com.example.dns.web.auth;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 登录频控拦截器（防暴力破解，等保 2.0 红线）：同一客户端 IP 在固定窗口内
 * 连续登录失败达到阈值后，后续登录请求直接拒绝（HTTP 429），绝不再触碰
 * PBKDF2 哈希计算——{@link SecurityAuditFilter} 只负责把失败"留痕"，
 * 本类负责把攻击者"挡在门外"，两者互补。
 *
 * <p><b>两套策略（由 {@code compliance.level2Enabled} 选择，见 AuthController）：</b></p>
 * <ul>
 *   <li><b>历史策略（默认关闭合规）</b>：5 次 / 60 秒，仅 IP 维度，
 *       {@code Retry-After: 60}，回环/内网豁免语义不变；</li>
 *   <li><b>等保二级策略（开启合规）</b>：5 次 / 300 秒，IP 维度 +
 *       <b>(username, ip) 账号维度</b>并存，{@code Retry-After: 300}；
 *       账号维度从第 5 次失败起锁定 5 分钟。</li>
 * </ul>
 *
 * <p><b>为什么账号维度按 (username, ip) 组合：</b>管理面常位于 NAT/反向代理之后，
 * 纯用户名维度会让同一出口 IP 下的攻击者把整个账号锁死（拒绝服务）；IP 维度
 * 已覆盖单点爆破。跨 IP 分布式撞库由 IP 维度与审计告警兜底，后续可再引入
 * 全局账号维度（需配合验证码/告警，避免误锁）。</p>
 *
 * <p><b>账号维度固定窗口 + 锁定时间：</b>首次失败开启 300 秒窗口；窗口内第 5 次
 * 失败时写入 {@code lockedUntil=now+300s}（从第 5 次起算锁满 5 分钟），
 * 到期后桶被惰性清理，计数重新开始。IP 维度仍是历史固定窗口语义。</p>
 *
 * <p><b>白名单防误伤（仅 IP 维度，运维红线）：</b></p>
 * <ul>
 *   <li>回环地址（127.x / ::1）完全豁免——运维本机调试绝不会被自己锁死；</li>
 *   <li>内网/链路本地地址（10.x、192.168.x、172.16-31.x、169.254.x、
 *       fe80::、fc00::/fd00::）阈值放宽 {@value #INTERNAL_MULTIPLIER} 倍——
 *       内网存在多设备共享出口/脚本误重试等误伤源，但仍保留硬上限防内网横向爆破；</li>
 *   <li><b>账号维度不做豁免</b>：合规要求“账号连续失败 5 次锁定”，若账号维度
 *       也豁免内网，内网横向爆破将无防护；NAT 友好性已由 (username, ip) 组合解决。</li>
 * </ul>
 *
 * <p><b>防内存膨胀：</b>拒绝路径不创建桶；后台守护虚拟线程按窗口周期清扫
 * 过期桶；IP / 账号桶数分别超过 {@value #MAX_TRACKED_IPS} / {@value #MAX_TRACKED_ACCOUNTS}
 * 时整体清空（伪造来源场景宁可重置计数也不允许 OOM）。</p>
 *
 * <p><b>性能契约：</b>全部方法 O(1) 无锁读 + {@code compute} 细粒度桶锁，
 * 不做任何 IO，登录热路径不因频控引入延迟。</p>
 */
public final class LoginRateLimiter {

    /** 外部 IP 触发 429 拦截的失败次数阈值（同一 IP，窗口内）。 */
    public static final int DEFAULT_MAX_FAILURES = 5;
    /** 历史频控窗口时长（毫秒）：窗口内失败超限即拦截，窗口滚动后重置。 */
    public static final long DEFAULT_WINDOW_MS = 60_000L;
    /** 等保二级频控窗口/锁定时长（毫秒）：5 分钟。 */
    public static final long COMPLIANCE_WINDOW_MS = 300_000L;
    /** 历史 429 响应 Retry-After 值（秒），保留给旧测试/调用方引用。 */
    public static final long RETRY_AFTER_SECONDS = DEFAULT_WINDOW_MS / 1_000L;
    /** 内网/链路本地 IP 的阈值放宽倍数（防运维与内网合法用户误伤）。 */
    static final int INTERNAL_MULTIPLIER = 10;
    /** 最多跟踪的 IP 桶数（防内存膨胀硬上限）。 */
    private static final int MAX_TRACKED_IPS = 10_000;
    /** 最多跟踪的账号桶数（防内存膨胀硬上限）。 */
    private static final int MAX_TRACKED_ACCOUNTS = 10_000;
    /** 过期桶清扫周期（毫秒）。 */
    private static final long CLEAN_INTERVAL_MS = 60_000L;

    /** 单 IP 失败桶：窗口内失败计数 + 窗口起始时间（毫秒）。 */
    private static final class Bucket {
        final AtomicInteger failures = new AtomicInteger();
        volatile long windowStartMs;
    }

    /** 单账号桶：固定窗口失败计数 + 窗口起点 + 锁定截止时间。 */
    private static final class AccountBucket {
        final AtomicInteger failures = new AtomicInteger();
        volatile long windowStartMs;
        /** 0 表示未锁定；大于 0 时，now 小于该值一律拒绝。 */
        volatile long lockedUntilMs;
    }

    private final int maxFailures;
    private final long windowMs;
    /** true 时启用回环/内网豁免与放宽（仅 IP 维度；生产默认）。 */
    private final boolean exemptInternal;
    /** true 时启用 (username, ip) 账号维度（等保二级策略）。 */
    private final boolean accountDimension;
    private final ConcurrentHashMap<String, Bucket> buckets = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AccountBucket> accounts = new ConcurrentHashMap<>();
    private final Thread cleaner;

    /** 生产默认构造：5 次 / 60 秒窗口，仅 IP 维度，启用内网豁免与放宽（历史行为）。 */
    public LoginRateLimiter() {
        this(DEFAULT_MAX_FAILURES, DEFAULT_WINDOW_MS, true, false);
    }

    /**
     * 兼容构造器：仅 IP 维度（历史行为）。
     *
     * @param maxFailures    窗口内失败次数阈值（下限 1）
     * @param windowMs       窗口时长毫秒（下限 1000）
     * @param exemptInternal 是否对回环地址豁免、内网地址放宽阈值
     */
    public LoginRateLimiter(int maxFailures, long windowMs, boolean exemptInternal) {
        this(maxFailures, windowMs, exemptInternal, false);
    }

    /**
     * 完整构造器。
     *
     * @param maxFailures      窗口内失败次数阈值（下限 1）
     * @param windowMs         窗口/锁定时长毫秒（下限 1000）
     * @param exemptInternal   IP 维度是否对回环豁免、内网放宽（账号维度始终严格）
     * @param accountDimension 是否启用 (username, ip) 账号维度
     */
    public LoginRateLimiter(int maxFailures, long windowMs, boolean exemptInternal,
                            boolean accountDimension) {
        this.maxFailures = Math.max(1, maxFailures);
        this.windowMs = Math.max(1_000L, windowMs);
        this.exemptInternal = exemptInternal;
        this.accountDimension = accountDimension;
        this.cleaner = Thread.ofVirtual().name("login-rate-cleaner").start(this::cleanLoop);
    }

    /**
     * 兼容旧调用：仅 IP 维度准入检查。
     *
     * @param clientIp 客户端 IP
     * @return true 允许继续登录流程
     */
    public boolean tryAcquire(String clientIp) {
        return tryAcquire(null, clientIp);
    }

    /**
     * 登录准入检查：先 IP 维度，再（启用时）(username, ip) 账号维度。
     * 返回 false 表示已超限，调用方必须直接返回 429，绝不再执行密码校验。
     *
     * @param username 登录用户名（null/空时跳过账号维度）
     * @param clientIp 客户端 IP（null/空串视为未知来源，按外部 IP 严格限流）
     * @return true 允许继续登录流程
     */
    public boolean tryAcquire(String username, String clientIp) {
        if (!ipAllowed(clientIp)) {
            return false;
        }
        return accountAllowed(username, clientIp);
    }

    private boolean ipAllowed(String clientIp) {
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

    private boolean accountAllowed(String username, String clientIp) {
        if (!accountDimension || username == null || username.isBlank()) {
            return true;
        }
        AccountBucket bucket = accounts.get(accountKey(username, clientIp));
        if (bucket == null) {
            return true;
        }
        long now = System.currentTimeMillis();
        if (bucket.lockedUntilMs > now) {
            return false;
        }
        if (now - bucket.windowStartMs >= windowMs) {
            // 窗口已滚动：允许本次请求，计数由 recordFailure 惰性重置
            return true;
        }
        return bucket.failures.get() < maxFailures;
    }

    /**
     * 兼容旧调用：仅记录 IP 维度失败。
     *
     * @param clientIp 客户端 IP
     */
    public void recordFailure(String clientIp) {
        recordFailure(null, clientIp);
    }

    /**
     * 记录一次登录失败：首败创建桶，窗口过期则重置计数与窗口起点；
     * 账号维度在同一窗口内累计到阈值时写入 5 分钟锁定截止时间。
     *
     * @param username 登录用户名（null/空时跳过账号维度）
     * @param clientIp 客户端 IP
     */
    public void recordFailure(String username, String clientIp) {
        recordIpFailure(clientIp);
        recordAccountFailure(username, clientIp);
    }

    private void recordIpFailure(String clientIp) {
        if (exemptInternal && isLoopback(clientIp)) {
            return;
        }
        long now = System.currentTimeMillis();
        if (buckets.size() > MAX_TRACKED_IPS) {
            // 伪造源 IP 扫描风暴的内存兜底：整体重置计数，绝不 OOM
            buckets.clear();
        }
        buckets.compute(clientIp, (k, existing) -> {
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
    }

    private void recordAccountFailure(String username, String clientIp) {
        if (!accountDimension || username == null || username.isBlank()) {
            return;
        }
        long now = System.currentTimeMillis();
        if (accounts.size() > MAX_TRACKED_ACCOUNTS) {
            accounts.clear();
        }
        accounts.compute(accountKey(username, clientIp), (k, existing) -> {
            if (existing == null) {
                AccountBucket created = new AccountBucket();
                created.windowStartMs = now;
                created.failures.set(1);
                return created;
            }
            if (now - existing.windowStartMs >= windowMs && existing.lockedUntilMs <= now) {
                existing.windowStartMs = now;
                existing.lockedUntilMs = 0L;
                existing.failures.set(1);
                return existing;
            }
            int failures = existing.failures.incrementAndGet();
            if (failures >= maxFailures) {
                // 从第 5 次失败起锁定完整窗口时长（5 分钟）
                existing.lockedUntilMs = now + windowMs;
            }
            return existing;
        });
    }

    /**
     * 兼容旧调用：登录成功清除该 IP 的失败计数。
     *
     * @param clientIp 客户端 IP
     */
    public void recordSuccess(String clientIp) {
        recordSuccess(null, clientIp);
    }

    /**
     * 登录成功：清除该 IP 与 (username, ip) 账号维度的失败计数
     * （合法用户偶尔输错密码不应被历史失败拖累）。
     *
     * @param username 登录用户名（null/空时只清 IP 桶）
     * @param clientIp 客户端 IP
     */
    public void recordSuccess(String username, String clientIp) {
        buckets.remove(clientIp);
        if (accountDimension && username != null && !username.isBlank()) {
            accounts.remove(accountKey(username, clientIp));
        }
    }

    /** 当前策略的 Retry-After 秒数（历史 60 / 等保 300）。 */
    public long retryAfterSeconds() {
        return windowMs / 1_000L;
    }

    /** 是否启用了账号维度（诊断/测试用）。 */
    public boolean accountDimensionEnabled() {
        return accountDimension;
    }

    /** 当前跟踪的 IP 桶数（诊断/测试用）。 */
    public int trackedIpCount() {
        return buckets.size();
    }

    /** 当前跟踪的账号桶数（诊断/测试用）。 */
    public int trackedAccountCount() {
        return accounts.size();
    }

    /** 该 IP 的生效阈值：内网放宽 {@value #INTERNAL_MULTIPLIER} 倍，外部 IP 严格阈值。 */
    private int effectiveLimit(String clientIp) {
        return exemptInternal && isInternalAddress(clientIp)
                ? maxFailures * INTERNAL_MULTIPLIER : maxFailures;
    }

    /** 过期桶清扫循环（守护虚拟线程）：按窗口周期移除已滚动出窗口/已解锁的桶。 */
    private void cleanLoop() {
        while (true) {
            try {
                Thread.sleep(CLEAN_INTERVAL_MS);
            } catch (InterruptedException e) {
                return;
            }
            long now = System.currentTimeMillis();
            buckets.values().removeIf(bucket -> now - bucket.windowStartMs >= windowMs);
            accounts.values().removeIf(bucket -> bucket.lockedUntilMs <= now
                    && now - bucket.windowStartMs >= windowMs);
        }
    }

    /** 账号维度键：用户名忽略大小写归一（防大小写变体绕过）+ 源 IP，避免跨 IP 误锁。 */
    private static String accountKey(String username, String clientIp) {
        return username.trim().toLowerCase(java.util.Locale.ROOT) + "\u0000"
                + (clientIp == null ? "" : clientIp);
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
        String lower = ip.toLowerCase(java.util.Locale.ROOT);
        return lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd");
    }

    /**
     * 该来源是否属于内网/回环（与 IP 频控豁免口径一致）。
     * 历史用户名维度限流复用它：内网/回环来源跳过用户名维度限流，避免运维本机/
     * 内网共享出口误伤。等保二级的账号维度不使用该豁免（见类注释）。
     *
     * @param ip 客户端 IP
     * @return true 表示受信任来源（内网/回环）
     */
    public static boolean isTrustedSource(String ip) {
        return isLoopback(ip) || isInternalAddress(ip);
    }
}