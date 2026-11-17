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

import java.util.List;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicIntegerArray;

/**
 * 基于代价能量函数的动态多目标联合调度器。
 *
 * <p>后台<strong>单线程</strong>每秒执行一次：读取各节点指标 → 计算代价能量 J → 施加
 * 积分健康加成 → Softmax 归一化 → 量化后发布到 {@link AtomicIntegerArray}（0~100）。
 * 主请求链路只读该数组（配合 {@link SmoothWeightedRoundRobinRouter} 做 SWRR 选路），
 * 计算与发布完全不在查询路径上。</p>
 *
 * <h2>代价能量函数（严格按给定公式）</h2>
 * <pre>{@code
 * J = Math.exp(0.01 * μ) + 2.0 * Math.max(0, v) + 1.5 * Math.abs(a) + 1.0 * (σ / μ)
 * }</pre>
 * <ul>
 *   <li>{@code exp(0.01μ)}：RTT 绝对水平的指数惩罚，μ 每增加 100ms 约放大 e 倍；</li>
 *   <li>{@code 2*max(0,v)}：上行趋势惩罚，只惩罚变慢（v&gt;0），变快不奖励；</li>
 *   <li>{@code 1.5*|a|}：曲率惩罚，抖动越剧烈代价越高；</li>
 *   <li>{@code σ/μ}：相对离散度（变异系数），衡量稳定性。</li>
 * </ul>
 *
 * <h2>Softmax 权重（严格按给定公式）</h2>
 * <pre>{@code
 * W_i = Math.exp(-0.5 * J_i) / Σ Math.exp(-0.5 * J_k)
 * }</pre>
 * <p>熔断节点的 {@code W_i} 直接置 0。实现采用 Softmax 的平移不变性
 * （先减去最大 logit 再取指数），数学结果与原式完全相同，但可避免
 * {@code exp(-0.5J)} 在 J 很大时全部下溢为 0 导致 0/0。</p>
 *
 * <h2>积分控制</h2>
 * <p>{@link NodeMetrics#consecutivelyHealthy()} 为真（连续 N 个采样周期未熔断）时，
 * 在 logit 上叠加 {@code ln(integralBonusFactor)}，等价于对未归一化权重乘以
 * {@code integralBonusFactor}，再做 Softmax。只影响加成系数，不改变基底公式结构。</p>
 *
 * <h2>并发分层（不合并层次）</h2>
 * <ol>
 *   <li>计算路径：后台单线程 {@link #computeAndPublish()}，无锁；{@link AtomicBoolean}
 *       仅用于防止外部误触发导致重入。</li>
 *   <li>发布路径：逐元素写 {@link AtomicIntegerArray}，写过程中读方可能看到跨版本混合，
 *       但权重每秒才更新一次且相邻版本连续，影响有界。</li>
 *   <li>决策路径：主链路只读 {@code AtomicIntegerArray}，无锁、无分配阻塞。</li>
 * </ol>
 */
public final class DynamicWeightScheduler implements AutoCloseable {

    /** 发布量纲：权重缩放到 0~100。 */
    public static final int WEIGHT_SCALE = 100;

    /** 默认采样周期：1 秒（用户硬性要求）。 */
    public static final long DEFAULT_PERIOD_MILLIS = 1000L;

    /** 默认积分加成倍率：连续健康时权重 ×1.2。 */
    public static final double DEFAULT_INTEGRAL_BONUS_FACTOR = 1.2;

    private static final System.Logger LOG = System.getLogger(DynamicWeightScheduler.class.getName());

    private final List<NodeMetrics> nodes;
    private final BackoffController backoffController;
    private final double integralBonusFactor;
    private final AtomicIntegerArray publishedWeights;
    private final AtomicBoolean running = new AtomicBoolean();
    private final AtomicBoolean computing = new AtomicBoolean();
    private final ScheduledExecutorService sampler;

    /**
     * 使用默认积分加成倍率（1.2）创建调度器，尚未启动。
     *
     * @param nodes            节点指标列表，顺序即发布权重数组的下标
     * @param backoffController 熔断状态视图，不能为空
     */
    public DynamicWeightScheduler(List<NodeMetrics> nodes, BackoffController backoffController) {
        this(nodes, backoffController, DEFAULT_INTEGRAL_BONUS_FACTOR);
    }

    /**
     * @param nodes               节点指标列表，不能为空、不能含重复 nodeId
     * @param backoffController   熔断状态视图，不能为空
     * @param integralBonusFactor 连续健康加成倍率，必须 &gt;= 1.0
     */
    public DynamicWeightScheduler(List<NodeMetrics> nodes,
                                  BackoffController backoffController,
                                  double integralBonusFactor) {
        Objects.requireNonNull(nodes, "nodes");
        Objects.requireNonNull(backoffController, "backoffController");
        if (nodes.isEmpty()) {
            throw new IllegalArgumentException("nodes 不能为空");
        }
        if (!(integralBonusFactor >= 1.0) || !Double.isFinite(integralBonusFactor)) {
            throw new IllegalArgumentException("integralBonusFactor 必须 >= 1.0: " + integralBonusFactor);
        }
        this.nodes = List.copyOf(nodes);
        this.backoffController = backoffController;
        this.integralBonusFactor = integralBonusFactor;
        this.publishedWeights = new AtomicIntegerArray(this.nodes.size());
        this.sampler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "dns-weight-scheduler");
            thread.setDaemon(true);
            return thread;
        });
    }

    /**
     * 启动后台采样：先同步计算并发布一次（避免启动后首个周期内权重全 0），
     * 随后以固定 1 秒周期运行。重复调用无副作用。
     */
    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        computeAndPublish();
        sampler.scheduleAtFixedRate(this::safeTick,
                DEFAULT_PERIOD_MILLIS, DEFAULT_PERIOD_MILLIS, TimeUnit.MILLISECONDS);
    }

    /**
     * 同步执行一次“采样 → 计算 → 发布”。仅供启动时调用与测试直接驱动；
     * 正常运行时只由后台单线程调用。若上一次计算尚未结束则本轮直接跳过。
     */
    public void computeAndPublish() {
        if (!computing.compareAndSet(false, true)) {
            return;
        }
        try {
            publish(computeWeights());
        } finally {
            computing.set(false);
        }
    }

    private double[] computeWeights() {
        int size = nodes.size();
        double[] logits = new double[size];
        boolean[] eligible = new boolean[size];

        for (int i = 0; i < size; i++) {
            NodeMetrics metrics = nodes.get(i);
            boolean circuitOpen = backoffController.isCircuitOpen(metrics.nodeId());
            metrics.recordHealth(!circuitOpen);
            if (circuitOpen) {
                logits[i] = Double.NEGATIVE_INFINITY;
                eligible[i] = false;
                continue;
            }
            NodeMetrics.Snapshot snapshot = metrics.snapshot();
            double energy = costEnergy(
                    snapshot.mu(),
                    snapshot.firstDerivative(),
                    snapshot.secondDerivative(),
                    snapshot.sigma());
            double bonus = metrics.consecutivelyHealthy() ? integralBonusFactor : 1.0;
            double logit = -0.5 * energy + Math.log(bonus);
            logits[i] = logit;
            eligible[i] = true;
        }

        double[] normalized = softmax(logits);
        for (int i = 0; i < size; i++) {
            if (!eligible[i]) {
                normalized[i] = 0.0;
            }
        }
        return normalized;
    }

    private void publish(double[] normalizedWeights) {
        for (int i = 0; i < normalizedWeights.length; i++) {
            publishedWeights.set(i, quantize(normalizedWeights[i]));
        }
    }

    private void safeTick() {
        try {
            computeAndPublish();
        } catch (Throwable throwable) {
            LOG.log(System.Logger.Level.WARNING, "动态权重计算失败，保留上一版权重", throwable);
        }
    }

    /**
     * 代价能量函数 J（严格按给定公式实现）。
     *
     * <p>冷启动保护：节点尚无样本时 μ=σ=0，公式中 {@code σ/μ} 在数学上未定义。
     * 本实现将该项贡献定义为 0（无观测即无离散度），不改变其余三项；这不是调整公式，
     * 而是对 0/0 的定义域补全。</p>
     *
     * @param mu    EMA RTT（毫秒）
     * @param v     一阶导（毫秒/周期）
     * @param a     二阶导（毫秒/周期²）
     * @param sigma 最近窗口 RTT 标准差（毫秒）
     * @return 非负代价能量；RTT 极大时可能为 {@link Double#POSITIVE_INFINITY}
     */
    public static double costEnergy(double mu, double v, double a, double sigma) {
        double rttTerm = Math.exp(0.01 * mu);
        double trendTerm = 2.0 * Math.max(0.0, v);
        double curvatureTerm = 1.5 * Math.abs(a);
        double stabilityTerm = (mu > 0.0 && Double.isFinite(mu) && Double.isFinite(sigma))
                ? sigma / mu
                : 0.0;
        return rttTerm + trendTerm + curvatureTerm + stabilityTerm;
    }

    /**
     * Softmax 归一化：输入为已加上积分加成的 logit（即 {@code -0.5*J + ln(bonus)}）。
     *
     * <p>平移不变性优化：先减去最大 logit 再取 {@code exp}，与原式
     * {@code exp(x_i)/Σexp(x_k)} 结果相同；{@code -∞}/NaN 的输入权重为 0。
     * 全部输入不可用时返回全 0（由调用方处理“无可用上游”）。</p>
     *
     * @param logits 各节点 logit
     * @return 归一化权重，长度与输入一致
     */
    public static double[] softmax(double[] logits) {
        Objects.requireNonNull(logits, "logits");
        int size = logits.length;
        double[] weights = new double[size];
        double max = Double.NEGATIVE_INFINITY;
        for (double logit : logits) {
            if (!Double.isNaN(logit) && logit > max) {
                max = logit;
            }
        }
        if (max == Double.NEGATIVE_INFINITY) {
            return weights;
        }
        double sum = 0.0;
        for (int i = 0; i < size; i++) {
            double logit = logits[i];
            if (Double.isNaN(logit) || logit == Double.NEGATIVE_INFINITY) {
                weights[i] = 0.0;
                continue;
            }
            double value = Math.exp(logit - max);
            weights[i] = value;
            sum += value;
        }
        if (!(sum > 0.0) || !Double.isFinite(sum)) {
            return new double[size];
        }
        for (int i = 0; i < size; i++) {
            weights[i] /= sum;
        }
        return weights;
    }

    /**
     * 将归一化权重映射到 0~100 的整数发布值。
     * 非熔断且权重为正但四舍五入为 0 时提升为 1，避免健康节点被量化饿死。
     */
    static int quantize(double normalizedWeight) {
        if (!(normalizedWeight > 0.0) || Double.isNaN(normalizedWeight)) {
            return 0;
        }
        long scaled = Math.round(normalizedWeight * WEIGHT_SCALE);
        if (scaled <= 0L) {
            scaled = 1L;
        }
        if (scaled > WEIGHT_SCALE) {
            scaled = WEIGHT_SCALE;
        }
        return (int) scaled;
    }

    /**
     * 发布权重数组（长度 = 节点数，取值 0~100）。主请求链路直接读取此引用；
     * 调用方<strong>只读</strong>，任何写入都必须经由本调度器。
     */
    public AtomicIntegerArray weights() {
        return publishedWeights;
    }

    /** 当前发布权重的一次性拷贝（观测/测试用）。 */
    public int[] weightsSnapshot() {
        int size = publishedWeights.length();
        int[] copy = new int[size];
        for (int i = 0; i < size; i++) {
            copy[i] = publishedWeights.get(i);
        }
        return copy;
    }

    /** 节点指标列表（不可变视图，顺序与权重数组下标一致）。 */
    public List<NodeMetrics> nodes() {
        return nodes;
    }

    /** 节点数量。 */
    public int nodeCount() {
        return nodes.size();
    }

    /** 连续健康加成倍率。 */
    public double integralBonusFactor() {
        return integralBonusFactor;
    }

    /** 调度器是否已启动。 */
    public boolean isRunning() {
        return running.get();
    }

    /** 停止后台采样线程；幂等。 */
    @Override
    public void close() {
        running.set(false);
        sampler.shutdownNow();
    }
}