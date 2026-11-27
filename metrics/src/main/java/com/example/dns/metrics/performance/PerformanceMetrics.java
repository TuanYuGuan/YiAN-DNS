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

package com.example.dns.metrics.performance;

import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;

/**
 * 首页监控采集门面：
 * <ul>
 *   <li>第二排：延迟直方图、峰值 QPS（卡片主值为启动至今最高 60 秒窗口平均 QPS，
 *       单调不减；1 小时窗口峰值随 {@code peakQps} 诊断字段携带）、
 *       解析失败分类（60 秒滑动窗口 + 当前小时累加 + 启动至今累计）、
 *       5 秒粒度实时序列（当前 QPS / P 分位，最近 5 分钟）；</li>
 *   <li>历史曲线：秒级 QPS（12 小时）、小时级查询量/拦截量/失败次数/峰值 QPS/缓存命中率
 *       （均为单小时指标，最多 12 个点）。</li>
 * </ul>
 *
 * <p>查询热路径只调用无锁方法：{@link #recordQuery()}、
 * {@link #recordLatency(long, boolean, String)}、{@link #recordFailure(FailureKind, long)}、
 * {@link #recordBlocked()}、{@link #recordCacheAccess(boolean, boolean)}。
 * 快照聚合只在 Web 接口读取时执行，不进入 DNS 查询线程。</p>
 *
 * <p><b>失败率一致性：</b>查询入口秒由 {@link #recordQuery()} 返回，
 * 失败统计必须使用同一个秒；快照时所有窗口共用同一个 {@code nowSecond}。
 * 这两个约束保证失败数始终是总查询数的子集，失败率不会超过 100%。</p>
 *
 * <p><b>失败计数三口径：</b>{@link SlidingFailureStats} 的 60 秒窗口用于失败率
 * （会随旧秒滑出而衰减）；{@link HomeHistoryMetrics} 的小时桶用于 12 小时折线
 * （单小时指标，整点换槽）；{@code lifetimeFailures} 为启动至今累计总数
 * （卡片主值，与 dns.query.total 同为单调累加、不重置不衰减）。</p>
 */
public final class PerformanceMetrics {

    public static final int LATENCY_WINDOW_SECONDS = SlidingLatencyHistogram.WINDOW_SECONDS;
    public static final int PEAK_QPS_WINDOW_SECONDS = SlidingQpsWindow.PEAK_WINDOW_SECONDS;
    public static final int FAILURE_WINDOW_SECONDS = SlidingFailureStats.WINDOW_SECONDS;
    public static final int HISTORY_WINDOW_HOURS = HomeHistoryMetrics.WINDOW_HOURS;
    public static final int HISTORY_SECONDS = SlidingQpsWindow.HISTORY_SECONDS;
    public static final int CACHE_HISTORY_BUCKET_SECONDS = HomeHistoryMetrics.CACHE_BUCKET_SECONDS;
    public static final int REALTIME_SERIES_INTERVAL_SECONDS = FiveSecondSamples.INTERVAL_SECONDS;

    private final LongSupplier nanoClock;
    private final LongSupplier epochMillis;
    private final LatencyMetrics latency;
    private final SlidingQpsWindow qps;
    private final SlidingFailureStats failures;
    private final HomeHistoryMetrics history;
    private final FiveSecondSamples samples;
    // 启动至今的失败累计总数：与 dns.query.total 同为单调累加，不随窗口/整点重置
    private final LongAdder lifetimeFailures = new LongAdder();

    public PerformanceMetrics() {
        this(System::nanoTime, System::currentTimeMillis);
    }

    /**
     * @param nanoClock 单调纳秒时钟；生产使用 {@link System#nanoTime()}，测试可注入可控时钟
     */
    public PerformanceMetrics(LongSupplier nanoClock) {
        this(nanoClock, System::currentTimeMillis);
    }

    /**
     * @param nanoClock    单调纳秒时钟（延迟、QPS、失败窗口）
     * @param epochMillis  wall clock 毫秒（小时桶、5 秒采样、时间轴）
     */
    public PerformanceMetrics(LongSupplier nanoClock, LongSupplier epochMillis) {
        this.nanoClock = nanoClock;
        this.epochMillis = epochMillis;
        this.latency = new LatencyMetrics(nanoClock);
        this.qps = new SlidingQpsWindow(nanoClock);
        this.failures = new SlidingFailureStats(nanoClock);
        this.history = new HomeHistoryMetrics(epochMillis);
        this.samples = new FiveSecondSamples();
    }

    /**
     * 查询进入网关处理链：计入秒级 QPS、小时级查询量与失败率分母。
     *
     * @return 查询入口秒；调用方在响应完成时须把它传给
     *         {@link #recordFailure(FailureKind, long)}，确保分子与分母同秒
     */
    public long recordQuery() {
        long second = qps.recordQuery();
        history.recordQuery();
        return second;
    }

    /**
     * 记录一次完整链路耗时。
     *
     * @param elapsedNanos    入口接收至响应编码完成（发送前一步）的纳秒耗时
     * @param cacheHit        是否命中缓存
     * @param upstreamAddress 实际返回结果的上游节点；无上游参与时可为 null
     */
    public void recordLatency(long elapsedNanos, boolean cacheHit, String upstreamAddress) {
        latency.record(elapsedNanos, cacheHit, upstreamAddress);
    }

    /** 兼容入口：未提供查询入口秒时按当前秒记录。同时双写小时失败桶与累计总数。 */
    public void recordFailure(FailureKind kind) {
        failures.record(kind);
        history.recordFailure(kind);
        recordLifetime(kind);
    }

    /**
     * 记录一次解析失败；主动过滤拦截不得调用。
     *
     * <p>同时写入 60 秒滑动窗口（失败率）、小时累加桶（12 小时折线）与
     * 启动至今累计总数（卡片主值）。</p>
     *
     * @param kind        失败类型；NXDOMAIN 只观察，不计入失败数
     * @param querySecond 查询入口秒，必须来自 {@link #recordQuery()}
     */
    public void recordFailure(FailureKind kind, long querySecond) {
        failures.record(kind, querySecond);
        history.recordFailure(kind);
        recordLifetime(kind);
    }

    /**
     * 重启回填（SQLite 持久化恢复）：把历史累计失败数与启动至今峰值窗口计数
     * seed 回内存，使卡片主值在重启后延续而不是从零开始。
     * <p>
     * 必须先于查询流水线启动调用；峰值按 CAS max seed，不会把峰值改低。
     *
     * @param lifetimeFailures 历史累计失败总数（负数忽略）
     * @param lifetimePeakCount 历史峰值 60 秒窗口总查询数（负数忽略）
     */
    public void seedLifetime(long lifetimeFailures, long lifetimePeakCount) {
        if (lifetimeFailures > 0) {
            this.lifetimeFailures.add(lifetimeFailures);
        }
        qps.seedLifetimePeakCount(lifetimePeakCount);
    }

    /** 启动至今失败累计当前值，供 SQLite 统计快照持久化。 */
    public long lifetimeFailuresValue() {
        return lifetimeFailures.sum();
    }

    /** 启动至今峰值的 60 秒窗口原始计数，供 SQLite 统计快照持久化。 */
    public long lifetimePeakCountRaw() {
        return qps.lifetimePeakCountRaw();
    }

    /** 启动至今累计失败：口径与失败总数一致——null 与 NXDOMAIN 不计。 */
    private void recordLifetime(FailureKind kind) {
        if (kind != null && kind != FailureKind.NXDOMAIN) {
            lifetimeFailures.increment();
        }
    }

    /** 命中非 PASS 过滤动作（拦截/重写）：计入小时级拦截量。 */
    public void recordBlocked() {
        history.recordBlocked();
    }

    /**
     * 记录一次缓存访问结果，用于小时级命中率曲线。
     *
     * <p>主动过滤拦截不调用本方法；缓存命中记 hit，未命中且确有上游参与时记 miss。
     * 缓存整体关闭时全部查询会表现为未命中，命中率为 0%，与首页 KPI 口径一致。</p>
     *
     * @param cacheHit        本次响应是否来自缓存
     * @param upstreamInvolved 本次是否访问了上游（用于排除本地重写/短路应答）
     */
    public void recordCacheAccess(boolean cacheHit, boolean upstreamInvolved) {
        if (cacheHit) {
            history.recordCacheHit();
        } else if (upstreamInvolved) {
            history.recordCacheMiss();
        }
    }

    /**
     * 清空全部首页性能指标内存数据：秒级 QPS 缓冲（含启动至今峰值）、60 秒失败窗口、
     * 延迟直方图、小时历史桶、5 秒实时序列与启动至今失败累计。
     *
     * <p>供管理端「清除统计数据」调用；清除后统计从零重新开始（等价于服务刚启动）。
     * 各组件槽位均为原子替换，查询线程无需配合加锁。</p>
     */
    public void clear() {
        qps.clear();
        failures.clear();
        latency.clear();
        history.clear();
        samples.clear();
        lifetimeFailures.reset();
    }

    public PerformanceSnapshot snapshot() {
        // 统一快照时间基准：分母、失败、延迟、峰值 QPS 必须使用同一个秒，
        // 否则跨秒读取会让一个窗口比另一个多包含 1 秒，出现分子大于分母。
        long nowSecond = nanoClock.getAsLong() / 1_000_000_000L;
        long nowMillis = epochMillis.getAsLong();
        long totalQueries = qps.queriesInFailureWindow(nowSecond);
        LatencySnapshot latencySnapshot = latency.snapshot(nowSecond);
        // 当前 QPS 采样：最近 60 秒窗口平均，与首页“当前 QPS”卡片口径一致
        double currentQps = qps.totalInLastSeconds(FAILURE_WINDOW_SECONDS, nowSecond)
                / (double) FAILURE_WINDOW_SECONDS;
        // 每 5 秒桶至多采样一次；空桶由快照补 null，前端显示 null 而非 0
        samples.sample(nowMillis, currentQps, latencySnapshot.overall());
        return new PerformanceSnapshot(
                nowMillis,
                LATENCY_WINDOW_SECONDS,
                PEAK_QPS_WINDOW_SECONDS,
                FAILURE_WINDOW_SECONDS,
                totalQueries,
                latencySnapshot,
                qps.peakMinuteQps(nowSecond),
                qps.lifetimePeakQps(nowSecond),
                failures.snapshot(totalQueries, nowSecond),
                history.currentHourFailures(nowMillis),
                lifetimeFailures.sum(),
                samples.snapshot(nowMillis));
    }

    /** 首页历史曲线快照：小时级查询/拦截/失败/峰值/缓存命中率 + 秒级 QPS。 */
    public HomeHistorySnapshot snapshotHistory() {
        long nowSecond = nanoClock.getAsLong() / 1_000_000_000L;
        return history.snapshot(epochMillis.getAsLong(), nowSecond, qps);
    }

    /** 供测试/诊断读取单调时钟当前值。 */
    public LongSupplier nanoClock() {
        return nanoClock;
    }
}