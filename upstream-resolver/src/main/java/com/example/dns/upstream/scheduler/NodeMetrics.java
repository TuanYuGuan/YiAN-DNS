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

package com.example.dns.upstream.scheduler;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 单个上游节点的时序指标容器：EMA 平滑 RTT（μ）、一阶导（v）、二阶导（a）、
 * 标准差（σ），以及用于积分控制的大小为 N 的健康滑动窗口。
 *
 * <p>全部状态封装在一个不可变 {@link Snapshot} 中，通过
 * {@link AtomicReference#updateAndGet} 做无锁 CAS 更新；热路径（每次查询记录一次 RTT）
 * 不产生锁竞争，也不会因 {@code synchronized} 在 JDK 21 虚拟线程上 pin 载体线程。</p>
 *
 * <h2>数学定义（Δt 为一次采样，RTT 单位毫秒）</h2>
 * <ul>
 *   <li>EMA：{@code μ(t) = α * rtt(t) + (1 - α) * μ(t-1)}，α 默认 0.3</li>
 *   <li>一阶导：{@code v(t) = μ(t) - μ(t-1)}（RTT 变化速度，正数表示恶化）</li>
 *   <li>二阶导：{@code a(t) = μ(t) - 2*μ(t-1) + μ(t-2)}（恶化加速度）</li>
 *   <li>标准差：最近 {@code sigmaWindowSize} 个 RTT 样本的样本标准差
 *       （分母 {@code n-1}；样本数小于 2 时为 0）</li>
 * </ul>
 *
 * <h2>积分滑动窗口（连续健康判定）</h2>
 * <p>维护长度为 {@code integralWindowSize} 的布尔环形窗口，每个调度周期记录一次
 * “该节点是否未被熔断”。{@link #consecutivelyHealthy()} 沿用原有布尔阶跃语义：
 * 只有窗口已填满且其中全部为健康时才返回 {@code true}（作为对比字段保留）。</p>
 *
 * <p>该窗口是积分项 I 的离散形式：{@code h_i = (1/N) * Σ h(t-k)}；
 * {@link #healthRatio()} 给出连续的 {@code h_i ∈ [0, 1]}，供连续 sigmoid
 * 积分加成使用（见 {@link IntegralHealthBonus}）。</p>
 */
public final class NodeMetrics {

    private static final double DEFAULT_EMA_ALPHA = 0.3;
    private static final int DEFAULT_SIGMA_WINDOW_SIZE = 5;
    private static final int DEFAULT_INTEGRAL_WINDOW_SIZE = 10;

    private final String nodeId;
    private final double emaAlpha;
    private final int sigmaWindowSize;
    private final int integralWindowSize;
    private final AtomicReference<Snapshot> state;

    /**
     * 使用默认参数创建节点指标：α=0.3、σ 窗口=5、积分窗口=10（即连续 10 秒健康）。
     *
     * @param nodeId 节点唯一标识（通常取 {@code UpstreamEndpoint.authority()}）
     */
    public NodeMetrics(String nodeId) {
        this(nodeId, DEFAULT_EMA_ALPHA, DEFAULT_SIGMA_WINDOW_SIZE, DEFAULT_INTEGRAL_WINDOW_SIZE);
    }

    /**
     * @param nodeId             节点唯一标识，不能为空
     * @param emaAlpha           EMA 平滑系数，取值 (0, 1]
     * @param sigmaWindowSize    标准差滑动窗口大小，至少 2
     * @param integralWindowSize 积分健康窗口大小 N，至少 1
     */
    public NodeMetrics(String nodeId, double emaAlpha, int sigmaWindowSize, int integralWindowSize) {
        if (nodeId == null || nodeId.isBlank()) {
            throw new IllegalArgumentException("nodeId 不能为空");
        }
        if (!(emaAlpha > 0.0 && emaAlpha <= 1.0)) {
            throw new IllegalArgumentException("emaAlpha 必须在 (0, 1] 内: " + emaAlpha);
        }
        if (sigmaWindowSize < 2) {
            throw new IllegalArgumentException("sigmaWindowSize 至少为 2: " + sigmaWindowSize);
        }
        if (integralWindowSize < 1) {
            throw new IllegalArgumentException("integralWindowSize 至少为 1: " + integralWindowSize);
        }
        this.nodeId = nodeId;
        this.emaAlpha = emaAlpha;
        this.sigmaWindowSize = sigmaWindowSize;
        this.integralWindowSize = integralWindowSize;
        this.state = new AtomicReference<>(Snapshot.initial(sigmaWindowSize, integralWindowSize));
    }

    public String nodeId() {
        return nodeId;
    }

    public double emaAlpha() {
        return emaAlpha;
    }

    public int sigmaWindowSize() {
        return sigmaWindowSize;
    }

    public int integralWindowSize() {
        return integralWindowSize;
    }

    /**
     * 记录一次真实 RTT 样本（单位毫秒），原子更新 μ、v、a、σ。
     *
     * <p>该方法位于查询热路径，只做一次 CAS 循环。RTT 必须为正的有限值；
     * 非法样本直接抛异常而不是污染 EMA，调用方应在测量层保证输入有效。</p>
     *
     * @param rttMillis 本次查询的往返时延（毫秒）
     */
    public void recordSample(double rttMillis) {
        if (!(rttMillis > 0.0) || !Double.isFinite(rttMillis)) {
            throw new IllegalArgumentException("rttMillis 必须为正的有限值: " + rttMillis);
        }
        state.updateAndGet(previous -> nextSample(previous, rttMillis));
    }

    /**
     * 记录一次健康采样（由调度器每周期调用）：{@code healthy == false} 表示该节点
     * 本周期处于熔断 open 状态。
     *
     * @param healthy 本周期是否健康（未被熔断）
     */
    public void recordHealth(boolean healthy) {
        state.updateAndGet(previous -> nextHealth(previous, healthy));
    }

    /**
     * 原地复位全部时序状态（EMA/一阶二阶导/σ 窗口/积分健康窗口），
     * 节点标识与参数保持不变。供管理端“重置上游状态”与热更新状态重置开关使用。
     */
    public void reset() {
        state.set(Snapshot.initial(sigmaWindowSize, integralWindowSize));
    }

    /** 当前 EMA RTT（毫秒）。 */
    public double mu() {
        return state.get().mu();
    }

    /** 当前一阶导 v = μ(t) - μ(t-1)（毫秒/周期）。 */
    public double firstDerivative() {
        return state.get().firstDerivative();
    }

    /** 当前二阶导 a = μ(t) - 2*μ(t-1) + μ(t-2)（毫秒/周期²）。 */
    public double secondDerivative() {
        return state.get().secondDerivative();
    }

    /** 最近 σ 窗口内的样本标准差（毫秒）。 */
    public double sigma() {
        return state.get().sigma();
    }

    /** 已累计的 RTT 样本数。 */
    public long sampleCount() {
        return state.get().sampleCount();
    }

    /**
     * 积分窗口是否满足“连续健康”：窗口已填满且窗口内全部健康。
     *
     * @return {@code true} 表示连续 N 个周期未被熔断，可获得权重加成
     */
    public boolean consecutivelyHealthy() {
        Snapshot snapshot = state.get();
        return snapshot.healthFilled() >= integralWindowSize
                && snapshot.healthyCount() == integralWindowSize;
    }

    /**
     * 积分健康窗口内健康周期占比 {@code h_i ∈ [0, 1]}。
     *
     * <p>定义：{@code h_i = healthyCount / integralWindowSize}，即窗口 N 个采样槽位中
     * 有多少个是健康的。分母固定为窗口容量 N 而非“已填样本数”，原因有两点：</p>
     * <ol>
     *   <li>与积分项 {@code I = (1/N) * Σ h(t-k)} 的定义完全一致，未填满的空槽位
     *       按“不健康”计入，冷启动阶段 h_i 从 0 线性上升到 1，不会瞬间拿到满额加成；</li>
     *   <li>{@code healthyCount} 由 {@link #nextHealth} 增量维护，等于窗口内 {@code true}
     *       的数量，恒定 {@code ≤ integralWindowSize}，除法结果必然落在 [0, 1]。</li>
     * </ol>
     *
     * <p>该方法只读取不可变快照，位于后台采样线程（每周期一次），无锁无分配；
     * 不改变布尔环形窗口的任何结构或写入语义。</p>
     *
     * @return 窗口内健康周期占比，0 表示全不健康，1 表示全健康
     */
    public double healthRatio() {
        Snapshot snapshot = state.get();
        return (double) snapshot.healthyCount() / (double) integralWindowSize;
    }

    /** 返回当前不可变快照（数组字段已做防御性拷贝）。 */
    public Snapshot snapshot() {
        return state.get();
    }

    private Snapshot nextSample(Snapshot previous, double rttMillis) {
        double previousMu = previous.mu();
        double previousPreviousMu = previous.previousPreviousMu();
        double newMu;
        double v;
        double a;
        if (previous.sampleCount() == 0L) {
            newMu = rttMillis;
            v = 0.0;
            a = 0.0;
            previousMu = newMu;
            previousPreviousMu = newMu;
        } else {
            newMu = emaAlpha * rttMillis + (1.0 - emaAlpha) * previousMu;
            v = newMu - previousMu;
            a = newMu - 2.0 * previousMu + previousPreviousMu;
            previousPreviousMu = previousMu;
            previousMu = newMu;
        }

        double[] window = previous.rttWindow.clone();
        int cursor = previous.rttCursor();
        window[cursor] = rttMillis;
        cursor++;
        if (cursor == window.length) {
            cursor = 0;
        }
        int filled = previous.rttFilled();
        if (filled < window.length) {
            filled++;
        }
        double sigma = standardDeviation(window, filled);

        return new Snapshot(
                newMu,
                v,
                a,
                sigma,
                previous.sampleCount() + 1L,
                previousMu,
                previousPreviousMu,
                window,
                cursor,
                filled,
                previous.healthWindow.clone(),
                previous.healthCursor(),
                previous.healthFilled(),
                previous.healthyCount());
    }

    private Snapshot nextHealth(Snapshot previous, boolean healthy) {
        boolean[] window = previous.healthWindow.clone();
        int cursor = previous.healthCursor();
        boolean evicted = window[cursor];
        window[cursor] = healthy;
        cursor++;
        if (cursor == window.length) {
            cursor = 0;
        }
        int healthyCount = previous.healthyCount()
                + (healthy ? 1 : 0)
                - (evicted ? 1 : 0);
        int filled = previous.healthFilled();
        if (filled < window.length) {
            filled++;
        }
        return new Snapshot(
                previous.mu(),
                previous.firstDerivative(),
                previous.secondDerivative(),
                previous.sigma(),
                previous.sampleCount(),
                previous.previousMu(),
                previous.previousPreviousMu(),
                previous.rttWindow.clone(),
                previous.rttCursor(),
                previous.rttFilled(),
                window,
                cursor,
                filled,
                healthyCount);
    }

    private static double standardDeviation(double[] window, int filled) {
        if (filled < 2) {
            return 0.0;
        }
        double sum = 0.0;
        for (int i = 0; i < filled; i++) {
            sum += window[i];
        }
        double mean = sum / filled;
        double squared = 0.0;
        for (int i = 0; i < filled; i++) {
            double diff = window[i] - mean;
            squared += diff * diff;
        }
        return Math.sqrt(squared / (filled - 1));
    }

    /**
     * 不可变指标快照。数组字段在构造时与访问时均做防御性拷贝，
     * 内部计算直接访问字段以避免额外分配。
     */
    public record Snapshot(
            double mu,
            double firstDerivative,
            double secondDerivative,
            double sigma,
            long sampleCount,
            double previousMu,
            double previousPreviousMu,
            double[] rttWindow,
            int rttCursor,
            int rttFilled,
            boolean[] healthWindow,
            int healthCursor,
            int healthFilled,
            int healthyCount
    ) {

        public Snapshot {
            rttWindow = rttWindow.clone();
            healthWindow = healthWindow.clone();
        }

        static Snapshot initial(int sigmaWindowSize, int integralWindowSize) {
            return new Snapshot(
                    0.0, 0.0, 0.0, 0.0, 0L,
                    0.0, 0.0,
                    new double[sigmaWindowSize], 0, 0,
                    new boolean[integralWindowSize], 0, 0, 0);
        }

        @Override
        public double[] rttWindow() {
            return rttWindow.clone();
        }

        @Override
        public boolean[] healthWindow() {
            return healthWindow.clone();
        }
    }
}