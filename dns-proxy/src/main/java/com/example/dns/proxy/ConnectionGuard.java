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

import com.example.dns.metrics.MetricsRegistry;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.Inet6Address;
import java.util.HexFormat;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 连接准入闸门（Slowloris/连接耗尽防御的共享工具）：TCP、DoT、DoH 三个入口共用
 * 同一实例，实现<b>全局</b>与<b>单 IP（IPv6 按 /64 前缀聚合）</b>两维并发连接限额。
 *
 * <p>为什么需要：预测性容量闸门只统计"正在处理的查询"（虚拟线程占用），半开连接
 * 不占虚拟线程、不受闸门限制——没有本闸门时连接表可被无限撑大。</p>
 *
 * <p><b>IPv6 /64 前缀聚合（MiMO 二阶修复：堵死前缀轮换击穿）：</b>旧实现按完整 IP
 * 字符串分桶，攻击者在同一 /64 内轮换接口标识即可让 100 个不同 IP 各建 1 连接全部
 * 绕过单 IP 限额，打满全局熔断后所有正常用户 fail-closed 被拒（对正常用户的拒绝
 * 服务）。现在 IPv6 以 {@code Inet6Address.getAddress()} 取 16 字节地址、切片前
 * 8 字节（= /64 网段）经 {@link HexFormat} 转固定长度 Hex 串作为桶 Key——
 * <b>绝不做 String.split(":") 或文本拼接</b>（高频临时对象引发 GC 抖动）；
 * IPv4 保持完整 IP（/32 语义）不变。</p>
 *
 * <p><b>分级熔断降级（防 fail-closed 误伤正常用户）：</b></p>
 * <ul>
 *   <li>全局活跃数 ≤ 软限（{@value #DEFAULT_GLOBAL_MAX_CONNECTIONS}）：正常规则，
 *       单桶 ≤ {@value #DEFAULT_MAX_CONNECTIONS_PER_IP}；</li>
 *   <li>软限 &lt; 全局活跃数 ≤ 硬顶（{@value #DEFAULT_HARD_MAX_CONNECTIONS}）：
 *       进入<b>降级模式</b>——单桶 &gt; {@value #DEFAULT_DEGRADE_BUCKET_LIMIT} 的
 *       （高频复用者/攻击源）直接拒绝；单桶 ≤ 5 的（极可能是正常用户）继续放行；</li>
 *   <li>全局活跃数 &gt; 硬顶：无条件拒绝新连接（最终防线）。</li>
 * </ul>
 *
 * <p>线程安全要点：单 IP 计数桶的"判定 + 递增"与"递减 + 空桶清理"都放在
 * {@code ConcurrentHashMap.compute()} 内完成（同一 key 的 compute 在 bin 锁下串行），
 * 保证计数与桶清理之间不存在丢更新竞态；拒绝/断开路径绝不遗留空桶（内存泄漏红线）。</p>
 *
 * <p>可观测性：{@code dns.connections.rejected}（准入拒绝累计）、
 * {@code dns.connections.slowloris_killed}（绝对超时强杀累计）经
 * {@link MetricsRegistry} 埋点；{@code dns.connections.active} 由
 * {@code ConnectionsTracker#totalActive()} 承载。<b>拒绝 WARN 全局节流</b>：
 * 每秒最多 1 条（时间戳 CAS 闸门），洪峰拒绝绝不刷爆磁盘 I/O（MiMO 日志风暴面修复）。</p>
 */
public final class ConnectionGuard {

    /** 单 IP（IPv6 为 /64 前缀）最大并发连接数：正常模式下超过直接拒绝新连接。 */
    public static final int DEFAULT_MAX_CONNECTIONS_PER_IP = 50;
    /** 全局软限：超过进入降级模式（单桶 ≤ 5 的疑似正常用户继续放行）。 */
    public static final int DEFAULT_GLOBAL_MAX_CONNECTIONS = 10_000;
    /** 全局硬顶：超过无条件拒绝新连接（降级模式的最终防线）。 */
    public static final int DEFAULT_HARD_MAX_CONNECTIONS = 12_000;
    /** 降级模式下单桶（IP 或 /64）的放行上限：桶内活跃数超过即拒绝。 */
    public static final int DEFAULT_DEGRADE_BUCKET_LIMIT = 5;
    /** 拒绝 WARN 全局节流间隔（毫秒）：洪峰下每秒最多 1 条，防日志风暴打爆磁盘 I/O。 */
    static final long WARN_INTERVAL_MS = 1_000L;

    /** IPv6 桶 Key 前缀：与 IPv4 完整 IP 文本做命名空间隔离，杜绝跨族撞桶。 */
    private static final String IPV6_KEY_PREFIX = "v6:";
    /** Hex 转换器（无状态，共享实例避免高频分配）。 */
    private static final HexFormat HEX = HexFormat.of();
    /** /64 前缀的字节数（16 字节 IPv6 地址的前 8 字节）。 */
    private static final int IPV6_PREFIX_BYTES = 8;

    private final int maxConnectionsPerIp;
    private final int globalMaxConnections;
    private final int hardMaxConnections;
    private final int degradeBucketLimit;
    private final MetricsRegistry metrics;
    /** 单 IP（IPv6 为 /64 前缀）活跃连接计数桶；空桶必须在 release 时精确移除。 */
    private final ConcurrentHashMap<String, AtomicInteger> ipCounts = new ConcurrentHashMap<>();
    /** 全局活跃连接数（TCP + DoT + DoH 合计）。 */
    private final AtomicInteger globalCount = new AtomicInteger();
    /** 拒绝 WARN 节流闸门（时间戳 CAS：同一秒内只有一次 CAS 成功者打印）。 */
    private final AtomicLong lastRejectWarnAtMs = new AtomicLong();

    public ConnectionGuard(MetricsRegistry metrics) {
        this(DEFAULT_MAX_CONNECTIONS_PER_IP, DEFAULT_GLOBAL_MAX_CONNECTIONS, metrics);
    }

    public ConnectionGuard(int maxConnectionsPerIp, int globalMaxConnections,
                           MetricsRegistry metrics) {
        this(maxConnectionsPerIp, globalMaxConnections, DEFAULT_HARD_MAX_CONNECTIONS,
                DEFAULT_DEGRADE_BUCKET_LIMIT, metrics);
    }

    /**
     * 全参构造器（分级熔断参数可注入，测试用）。
     *
     * @param maxConnectionsPerIp 正常模式单桶上限
     * @param globalMaxConnections 全局软限（超过进入降级模式）
     * @param hardMaxConnections  全局硬顶（超过无条件拒绝）
     * @param degradeBucketLimit  降级模式单桶放行上限
     * @param metrics             指标注册表；null 时静默跳过埋点
     */
    public ConnectionGuard(int maxConnectionsPerIp, int globalMaxConnections,
                           int hardMaxConnections, int degradeBucketLimit,
                           MetricsRegistry metrics) {
        this.maxConnectionsPerIp = maxConnectionsPerIp > 0 ? maxConnectionsPerIp : Integer.MAX_VALUE;
        this.globalMaxConnections = globalMaxConnections > 0 ? globalMaxConnections : Integer.MAX_VALUE;
        this.hardMaxConnections = hardMaxConnections > 0 ? hardMaxConnections : Integer.MAX_VALUE;
        this.degradeBucketLimit = degradeBucketLimit > 0 ? degradeBucketLimit : 1;
        this.metrics = metrics;
    }

    /**
     * 连接准入：channelActive / serve 入口调用。超过单桶上限或全局熔断上限时
     * 返回 {@code false}，调用方必须立即关闭连接（绝不进入下游计数与处理链路）。
     *
     * @param clientIp 客户端 IP（未知的调用方传 null/空直接放行，由调用方决定兜底语义）
     * @param protocol 传输标识（TCP/DoT/DoH），用于日志与指标
     * @return true = 准入成功（后续必须配对调用 {@link #release(String)}）
     */
    public boolean tryAccept(String clientIp, String protocol) {
        if (clientIp == null || clientIp.isBlank()) {
            return true;
        }
        String bucketKey = bucketKey(clientIp);
        // 先占全局名额再判级：globalCount 即降级/硬顶判据（全局活跃数，含本连接）
        int global = globalCount.incrementAndGet();
        if (global > hardMaxConnections) {
            globalCount.decrementAndGet();
            metrics();
            warnRejectThrottled(clientIp, protocol,
                    "全局连接数超过硬顶 " + hardMaxConnections + "，无条件拒绝");
            return false;
        }
        boolean degradeMode = global > globalMaxConnections;
        boolean[] accepted = {false};
        ipCounts.compute(bucketKey, (k, bucket) -> {
            AtomicInteger counter = bucket == null ? new AtomicInteger() : bucket;
            int current = counter.get();
            int limit = degradeMode
                    ? Math.min(degradeBucketLimit, maxConnectionsPerIp)
                    : maxConnectionsPerIp;
            if (current >= limit) {
                // 降级模式：桶 > 5（高频复用者/攻击源）拒绝；正常模式：桶 ≥ 单 IP 上限拒绝。
                // 桶 ≤ 5（极可能是正常用户）在降级模式下继续放行，直到硬顶
                return counter;
            }
            counter.incrementAndGet();
            accepted[0] = true;
            return counter;
        });
        if (!accepted[0]) {
            globalCount.decrementAndGet();
            ipCounts.compute(bucketKey, (k, bucket) ->
                    bucket == null || bucket.get() <= 0 ? null : bucket);
            metrics();
            warnRejectThrottled(clientIp, protocol, degradeMode
                    ? "全局连接数超过软限 " + globalMaxConnections + " 触发降级，单桶（IPv6 按 /64 聚合）超过 "
                            + degradeBucketLimit + " 拒绝"
                    : "单 IP 连接数超过 " + maxConnectionsPerIp + " 拒绝");
            return false;
        }
        return true;
    }

    /**
     * 连接释放：channelInactive / serve finally 调用，必须与 {@link #tryAccept}
     * 成对。全局计数与单桶同步递减，桶归零后原子移除（空桶清理防内存泄漏）。
     * Key 归一化与 {@link #tryAccept} 完全同源（IPv6 /64 聚合），保证配对精确。
     */
    public void release(String clientIp) {
        if (clientIp == null || clientIp.isBlank()) {
            return;
        }
        globalCount.decrementAndGet();
        // 递减与清理在同一个 compute 内完成（bin 锁下串行），
        // 保证与 tryAccept 的判定+递增之间不存在丢更新竞态
        ipCounts.compute(bucketKey(clientIp), (k, bucket) -> {
            if (bucket == null) {
                return null;
            }
            return bucket.decrementAndGet() <= 0 ? null : bucket;
        });
    }

    /**
     * 绝对超时强杀（Slowloris 命中）：计入 {@code dns.connections.slowloris_killed}
     * 并输出 WARN。由 AbsoluteTimeoutHandler / TCP deadline / DoH 流级超时在强制
     * 断开时调用。<b>本方法不做节流</b>：强杀是低频精准事件（每个被杀连接恰好一条），
     * 逐条留痕是排障刚需；节流只针对洪峰性的准入拒绝。
     */
    public void slowlorisKilled(String clientIp, String protocol, String reason) {
        if (metrics != null) {
            metrics.incrementCounter("dns.connections.slowloris_killed");
        }
        System.err.println("[WARN] 发现慢速攻击/连接耗尽，强制断开 IP: " + clientIp
                + "（" + protocol + " " + reason + "）");
    }

    /** 当前全局活跃连接数（TCP + DoT + DoH）。 */
    public int globalActive() {
        return Math.max(globalCount.get(), 0);
    }

    /** 指定 IP 当前活跃连接数（诊断用；IPv6 按 /64 聚合口径，与桶 Key 同源）。 */
    public int ipActive(String clientIp) {
        AtomicInteger bucket = ipCounts.get(bucketKey(clientIp));
        return bucket == null ? 0 : bucket.get();
    }

    /** 指标埋点：metrics 未注入（测试/嵌入兼容）时静默跳过。 */
    private void metrics() {
        if (metrics != null) {
            metrics.incrementCounter("dns.connections.rejected");
        }
    }

    /**
     * 拒绝 WARN 全局节流（MiMO 日志风暴面修复）：时间戳 CAS 闸门保证同一秒内
     * 并发拒绝只有一条打印成功——{@code compareAndSet} 原子性替代任何锁，
     * 洪峰下热路径零阻塞（CAS 失败直接放弃打印）。
     */
    private void warnRejectThrottled(String clientIp, String protocol, String reason) {
        long now = System.currentTimeMillis();
        long last = lastRejectWarnAtMs.get();
        if (now - last >= WARN_INTERVAL_MS && lastRejectWarnAtMs.compareAndSet(last, now)) {
            System.err.println("[WARN] 发现慢速攻击/连接耗尽，强制断开 IP: " + clientIp
                    + "（" + protocol + " " + reason + "，同类告警已按秒节流）");
        }
    }

    /**
     * 计数桶 Key 归一化（内存安全红线实现）：IPv6 取 {@code getAddress()} 的
     * 16 字节、切片前 8 字节（= /64 网段）经 {@link HexFormat} 转固定 16 字符
     * Hex 串——<b>全程无 String.split(":")、无逐段 new String()</b>，单次准入只
     * 产生一个 16 字符 Key 字符串（对字面量 IP 的 {@code getByName} 是纯解析，
     * 绝不触发 DNS 查询），高频分配被压到最低，防 GC 抖动。IPv4 与解析失败
     * 场景原样返回（/32 语义与旧行为完全一致）。
     */
    private static String bucketKey(String clientIp) {
        InetAddress address;
        try {
            address = InetAddress.getByName(clientIp);
        } catch (RuntimeException | java.io.IOException e) {
            // 非 IP 字面量（理论上不会出现：调用方传的都是 getHostAddress 产物）：
            // 保守回退原文本，行为与旧实现一致
            return clientIp;
        }
        if (address instanceof Inet4Address) {
            return clientIp;
        }
        if (address instanceof Inet6Address) {
            byte[] bytes = address.getAddress();
            return IPV6_KEY_PREFIX + HEX.formatHex(bytes, 0, IPV6_PREFIX_BYTES);
        }
        return clientIp;
    }
}
