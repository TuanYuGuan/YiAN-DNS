/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of the Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.proxy.concurrent;

import com.example.dns.metrics.MetricsRegistry;

import java.net.InetSocketAddress;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;

/**
 * P1-15：UDP 出口按源 IP 令牌桶限速（单源速率准入层）。
 *
 * <p><b>与既有算法正交（红线）</b>：本类是独立判定单元，只被 {@code UdpDnsProxyServer}
 * 在 accept 线程调用——不修改泰勒余项闸门（{@code PredictiveVirtualThreadGuard}
 * 的 Semaphore 动态许可与泰勒公式）、不修改 SWRR/代价能量 J 权重、不修改缓存 TTL、
 * 不碰 1D-CNN。判定发生在泰勒闸门<b>之前</b>，互不读写对方状态。</p>
 *
 * <p><b>开关口径（P1 全局约束）</b>：{@code tryAcquire} 首行检查
 * {@code level2Enabled}——关闭态直接放行且<b>零桶状态读写、零计数</b>
 * （热路径仅一次 volatile 读 + 分支，判定不进入）；支持运行期热开关。</p>
 *
 * <p><b>参数校准（Little 定律 + Zipf 重尾，常量单一来源）</b>：
 * 单源稳态上限 {@value #DEFAULT_RATE_PER_SECOND} token/s，突发容量
 * {@value #DEFAULT_CAPACITY} = λ_burst·W_burst（500/s × 2s 突发窗口）；
 * Zipf(α≈1.1) 下 N=1000 源的最大源合法份额 ≈13%，企业网关基线 ~4000 QPS
 * 时最大源合法峰值 ≈500/s——阈值恰为合法重源上界，同时给放大攻击留
 * 200×+ 的截断余量。实际部署经 {@link #setThresholds} 注入调整（零配置键）。</p>
 *
 * <p><b>状态与并发契约</b>：{@code ConcurrentHashMap<Object,Bucket>}，key=源
 * {@link java.net.InetAddress} 对象（引用复用 + JDK 内建 hashCode 缓存，
 * 热路径零字符串分配；unresolved 防御回退 hostname 字符串——该场景
 * {@code getHostString()} 返回已有引用同样零分配）；同地址不同对象经
 * InetAddress.equals 正确合并为同桶。Bucket 为纯字段（tokens/lastRefillNanos）
 * lazy refill 纯整数运算（{@code elapsed×rate/1_000_000_000}，无浮点、无分配、无循环）。
 * <b>仅从 UDP accept 单线程与单测调用</b>（JVM 现实下单线程读写字段即无锁）；
 * 若未来调用点变为多线程，必须先升级为原子字段——本类不提供锁。
 * 无界增长防护：{@value #DEFAULT_MAX_BUCKETS} 上限，插入超限触发一次全扫
 * 淘汰（空闲 ≥5 分钟即回收：lazy refill 下空闲时长已蕴含可补满——补满耗时
 * ≤{@code capacity/rate}=2s ≪ 5min，丢弃未消费令牌无损）；淘汰后仍超限 →
 * 拒绝新源（内存保护优先，fail-closed），计数同样计入
 * {@code dns.query.rate_limited}。</p>
 *
 * <p><b>拒绝语义</b>：耗尽/无桶资源时返回 {@code false}——调用方回 SERVFAIL
 * （与泰勒闸门拒绝先例同哲学：不建虚拟线程、不进流水线、固定小包不放大上游），
 * 本类内部同时递增 {@code dns.query.rate_limited} 计数（P1-13 告警引擎
 * 以该计数与 total 的差分做 rate-limit-flood 预警）。</p>
 */
public final class PerIpRateLimiter {

    /** 单源稳态补充速率（token/秒）——Little 定律 λ_burst=500/s。 */
    public static final long DEFAULT_RATE_PER_SECOND = 500L;
    /** 桶容量（=突发上限）——C=λ·W=500/s×2s。 */
    public static final long DEFAULT_CAPACITY = 1_000L;
    /** 空闲桶淘汰阈值（纳秒）：距上次补充 ≥5 分钟且令牌满即视为可回收。 */
    static final long DEFAULT_IDLE_EVICT_NANOS = 5L * 60L * 1_000_000_000L;
    /** 桶数量上限（≈4MB 内存上界）；超限触发全扫淘汰，仍超限则拒绝新源。 */
    static final int DEFAULT_MAX_BUCKETS = 65_536;
    /** 限速计数（与 dns.query.total/dns.query.blocked 同注册表风格）。 */
    public static final String RATE_LIMITED_COUNTER = "dns.query.rate_limited";

    private final MetricsRegistry metrics;
    private final BooleanSupplier level2Enabled;
    private volatile long ratePerSecond = DEFAULT_RATE_PER_SECOND;
    private volatile long capacity = DEFAULT_CAPACITY;
    private volatile long idleEvictNanos = DEFAULT_IDLE_EVICT_NANOS;
    private final int maxBuckets = DEFAULT_MAX_BUCKETS;
    private final ConcurrentHashMap<Object, Bucket> buckets = new ConcurrentHashMap<>();

    /**
     * 单源令牌：纯字段。主调用点为 acceptLoop 单线程（JVM 单线程读写字段
     * 即天然无锁）；多线程调用前必须升级为原子字段（见类 Javadoc 契约）。
     */
    private static final class Bucket {
        long tokens;
        long lastRefillNanos;

        Bucket(long initialTokens, long nowNanos) {
            this.tokens = initialTokens;
            this.lastRefillNanos = nowNanos;
        }

        /** lazy refill + 取 1 令牌（纯整数、无浮点、无分配）。 */
        boolean tryTake(long ratePerSecond, long capacity, long nowNanos) {
            long elapsed = nowNanos - lastRefillNanos;
            if (elapsed > 0L) {
                // 溢出防护：补满所需时长即封顶 elapsed，避免 elapsed×rate 溢出
                // （长期空闲后首包直接补满，而非溢出为负导致永不补充）
                long maxElapsed = capacity * 1_000_000_000L / ratePerSecond + 1L;
                if (elapsed >= maxElapsed) {
                    tokens = capacity;
                    lastRefillNanos = nowNanos;
                } else {
                    long refill = elapsed * ratePerSecond / 1_000_000_000L;
                    if (refill > 0L) {
                        tokens = Math.min(capacity, tokens + refill);
                        lastRefillNanos = nowNanos;
                    }
                }
            }
            if (tokens >= 1L) {
                tokens -= 1L;
                return true;
            }
            return false;
        }
    }

    public PerIpRateLimiter(MetricsRegistry metrics, BooleanSupplier level2Enabled) {
        this.metrics = metrics;
        this.level2Enabled = level2Enabled == null ? () -> false : level2Enabled;
    }

    /** 测试/装配注入阈值（常量单源的合法覆盖点，零配置键）。 */
    public void setThresholds(long ratePerSecond, long capacity) {
        if (ratePerSecond <= 0 || capacity <= 0) {
            throw new IllegalArgumentException("rate/capacity 必须为正");
        }
        this.ratePerSecond = ratePerSecond;
        this.capacity = capacity;
    }

    /** 测试注入时钟（纳秒），默认 System.nanoTime。 */
    private java.util.function.LongSupplier nanoClock = System::nanoTime;

    public void setNanoClock(java.util.function.LongSupplier nanoClock) {
        this.nanoClock = nanoClock == null ? System::nanoTime : nanoClock;
    }

    /** 观测方法（单测）：当前桶数量。 */
    int bucketCount() {
        return buckets.size();
    }

    /**
     * 单源准入判定（UDP accept 线程调用）。
     *
     * @return true=放行；false=拒绝（调用方回 SERVFAIL）
     */
    public boolean tryAcquire(InetSocketAddress source) {
        if (!level2Enabled.getAsBoolean()) {
            return true;   // 关闭态：零桶读写、零计数（全局约束）
        }
        if (source == null) {
            return true;   // 理论不可达；防御性放行避免自身 bug 造成全局拒绝
        }
        // key=InetAddress 引用（零分配）；IP 字面量构造的地址 hostname=null，
        // getHostString() 会经 getHostAddress() 每次新建字符串——热路径禁止。
        Object key = source.getAddress();
        if (key == null) {
            key = source.getHostString();   // unresolved 防御：返回已有引用
        }
        Bucket bucket = buckets.get(key);
        if (bucket == null) {
            bucket = buckets.computeIfAbsent(key,
                    k -> new Bucket(capacity, nanoClock.getAsLong()));
            if (buckets.size() > maxBuckets) {
                if (!evictIdle()) {
                    // 仍超限：拒绝新源（内存保护 fail-closed），新插入的桶回滚
                    buckets.remove(key);
                    countLimited();
                    return false;
                }
            }
        }
        if (bucket.tryTake(ratePerSecond, capacity, nanoClock.getAsLong())) {
            return true;
        }
        countLimited();
        return false;
    }

    private void countLimited() {
        if (metrics != null) {
            try {
                metrics.incrementCounter(RATE_LIMITED_COUNTER);
            } catch (RuntimeException ignored) {
                // 计数失败不改变准入结果
            }
        }
    }

    /** 全扫淘汰空闲桶；返回 true 表示已回收出空间。 */
    private boolean evictIdle() {
        long now = nanoClock.getAsLong();
        // 仅按空闲时长判定：lazy refill 下空闲 ≥5min 蕴含令牌可补满
        // （补满耗时 ≤ capacity/rate = 2s ≪ 5min），丢弃未消费令牌无损；
        // 且插入即 tryTake 会使 tokens 恒为 capacity-1，“令牌满”条件不可达。
        buckets.entrySet().removeIf(entry ->
                now - entry.getValue().lastRefillNanos >= idleEvictNanos);
        return buckets.size() <= maxBuckets;
    }
}