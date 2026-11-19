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

import com.example.dns.upstream.UpstreamCandidate;
import com.example.dns.upstream.health.UpstreamHealth;
import com.example.dns.upstream.state.UpstreamStateRegistry;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * 动态加权调度的装配单元：把一批 {@link UpstreamCandidate} 绑定到
 * {@link NodeMetrics}、{@link DynamicWeightScheduler}、{@link SmoothWeightedRoundRobinRouter}
 * 与 {@link DynamicWeightedUpstreamSelector}，并负责生命周期。
 *
 * <p>装配职责：</p>
 * <ol>
 *   <li>为每个候选创建独立 {@link NodeMetrics}，节点 ID 取 {@code candidate.authority()}；</li>
 *   <li>用候选现有的 {@link UpstreamHealth#isOpen()} 适配 {@link BackoffController}；</li>
 *   <li>创建并 {@code start()} 调度器（后台单线程每秒发布权重）；</li>
 *   <li>暴露 {@link #selector()} 注入 {@code UpstreamForwarder}；</li>
 *   <li>暴露 {@link #recordRtt(UpstreamCandidate, double)} 作为转发器的 RTT 打点回调。</li>
 * </ol>
 *
 * <p>指标映射使用 {@link IdentityHashMap} 以候选对象身份为键：即使配置里出现
 * 相同 {@code host:port} 的重复条目，打点也不会串到另一个候选的指标上。
 * 该 Map 在构造完成后只读，多查询线程并发读取安全。</p>
 *
 * <p>生命周期：{@link #close()} 关闭后台采样线程，幂等；必须由网关在
 * {@code UpstreamForwarder.close()} 之后调用（逆序释放）。</p>
 */
public final class WeightedUpstreamScheduling implements AutoCloseable {

    private final Map<UpstreamCandidate, NodeMetrics> metricsByCandidate;
    private final DynamicWeightScheduler scheduler;
    private final SmoothWeightedRoundRobinRouter router;
    private final DynamicWeightedUpstreamSelector selector;

    private WeightedUpstreamScheduling(Map<UpstreamCandidate, NodeMetrics> metricsByCandidate,
                                       DynamicWeightScheduler scheduler,
                                       SmoothWeightedRoundRobinRouter router,
                                       DynamicWeightedUpstreamSelector selector) {
        this.metricsByCandidate = metricsByCandidate;
        this.scheduler = scheduler;
        this.router = router;
        this.selector = selector;
    }

    /** 使用默认连续积分加成参数（bMin=1.0、bMax=1.2、threshold=0.9、k=15.0）装配。 */
    public static WeightedUpstreamScheduling create(List<UpstreamCandidate> candidates) {
        return create(candidates, DynamicWeightScheduler.DEFAULT_INTEGRAL_BONUS_FACTOR, null);
    }

    /**
     * @param candidates           上游候选，不能为空
     * @param integralBonusFactor  连续积分加成上限 bMax（下限固定 1.0），必须 &gt;= 1.0
     */
    public static WeightedUpstreamScheduling create(List<UpstreamCandidate> candidates,
                                                    double integralBonusFactor) {
        return create(candidates, integralBonusFactor, null);
    }

    /** 使用默认积分加成倍率并复用状态表的装配入口。 */
    public static WeightedUpstreamScheduling create(List<UpstreamCandidate> candidates,
                                                    UpstreamStateRegistry registry) {
        return create(candidates, DynamicWeightScheduler.DEFAULT_INTEGRAL_BONUS_FACTOR, registry);
    }

    /**
     * 热更新装配入口：NodeMetrics 按 {@link UpstreamStateRegistry} 复用，
     * 熔断器沿用候选中已复用的实例。
     *
     * <p>创建后<b>不会</b>自动启动后台采样：调用方须在旧调度器 close() 之后显式
     * {@link #start()}。否则新旧两个采样线程会并发写同一批 NodeMetrics
     * （CAS 安全，但 EMA/σ 数值失真、采样频率翻倍）。</p>
     *
     * @param registry 状态复用表；为 null 时每次全新构建
     */
    public static WeightedUpstreamScheduling create(List<UpstreamCandidate> candidates,
                                                    double integralBonusFactor,
                                                    UpstreamStateRegistry registry) {
        if (candidates == null || candidates.isEmpty()) {
            throw new IllegalArgumentException("candidates 不能为空");
        }
        List<NodeMetrics> nodes = new ArrayList<>(candidates.size());
        Map<UpstreamCandidate, NodeMetrics> metricsByCandidate =
                new IdentityHashMap<>(candidates.size());
        Map<String, UpstreamHealth> healthByNode = new LinkedHashMap<>();
        List<String> identities = registry == null ? null
                : UpstreamStateRegistry.identitiesOf(candidates.stream()
                        .map(UpstreamCandidate::endpoint)
                        .toList());

        for (int i = 0; i < candidates.size(); i++) {
            UpstreamCandidate candidate = candidates.get(i);
            Objects.requireNonNull(candidate, "candidate");
            NodeMetrics metrics = registry == null
                    ? new NodeMetrics(candidate.authority())
                    : registry.metricsFor(identities.get(i));
            nodes.add(metrics);
            metricsByCandidate.put(candidate, metrics);
            // 同一 authority 重复配置时保留首个熔断视图；打点仍按候选对象精确对应
            healthByNode.putIfAbsent(candidate.authority(), candidate.health());
        }

        BackoffController backoff = nodeId -> {
            UpstreamHealth health = healthByNode.get(nodeId);
            return health != null && health.isOpen();
        };

        DynamicWeightScheduler scheduler =
                new DynamicWeightScheduler(nodes, backoff, integralBonusFactor);
        SmoothWeightedRoundRobinRouter router =
                new SmoothWeightedRoundRobinRouter(scheduler.weights());
        DynamicWeightedUpstreamSelector selector = new DynamicWeightedUpstreamSelector(
                candidates, router, scheduler.weights());
        return new WeightedUpstreamScheduling(
                metricsByCandidate, scheduler, router, selector);
    }

    /** 启动后台权重采样（幂等）；热更新路径必须在旧调度器 close() 之后调用。 */
    public void start() {
        scheduler.start();
    }

    /** 立即按当前指标重算并发布一次权重（管理端重置状态后调用，避免等待下一个采样周期）。 */
    public void refreshWeights() {
        scheduler.computeAndPublish();
    }

    /**
     * RTT 打点回调：网络请求成功返回后由 {@code UpstreamForwarder} 调用。
     * 非法样本直接忽略，绝不让测量异常污染查询链路。
     *
     * @param candidate 被请求的上游候选
     * @param rttMillis 本次往返时延（毫秒），必须为正
     */
    public void recordRtt(UpstreamCandidate candidate, double rttMillis) {
        NodeMetrics metrics = metricsByCandidate.get(candidate);
        if (metrics != null && rttMillis > 0.0 && Double.isFinite(rttMillis)) {
            metrics.recordSample(rttMillis);
        }
    }

    /** 注入 {@code UpstreamForwarder} 的加权选择器。 */
    public DynamicWeightedUpstreamSelector selector() {
        return selector;
    }

    /** 后台权重调度器（观测/测试用）。 */
    public DynamicWeightScheduler scheduler() {
        return scheduler;
    }

    /** SWRR 路由器（观测/测试用）。 */
    public SmoothWeightedRoundRobinRouter router() {
        return router;
    }

    /** 候选 → 指标映射的只读视图。 */
    public Map<UpstreamCandidate, NodeMetrics> metricsByCandidate() {
        return java.util.Collections.unmodifiableMap(metricsByCandidate);
    }

    /** 关闭后台调度器；幂等。 */
    @Override
    public void close() {
        scheduler.close();
    }
}