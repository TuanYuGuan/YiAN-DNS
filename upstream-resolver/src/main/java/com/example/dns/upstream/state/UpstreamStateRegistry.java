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

package com.example.dns.upstream.state;

import com.example.dns.upstream.UpstreamEndpoint;
import com.example.dns.upstream.health.UpstreamHealth;
import com.example.dns.upstream.scheduler.NodeMetrics;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 热更新状态复用表：按“节点身份 + 生效参数”保留熔断器与动态权重指标，
 * 避免每次保存配置都重建 {@link UpstreamHealth} 与 {@link NodeMetrics} 造成冷启动。
 *
 * <p>身份 = {@code authority + "#" + 同一 authority 的出现序号}，与列表全局下标无关：
 * 删除/重排其他节点不会把 A 的状态挂到 B 上；配置里出现两条相同 {@code host:port}
 * 时也各自独立。</p>
 *
 * <p>参数变化（failureThreshold/cooldownMs）会生成新的 {@link HealthKey}，旧计数不迁移
 * ——阈值或冷却时间已变，沿用旧连续失败计数在语义上不成立。</p>
 *
 * <p>生命周期：{@link #reset()} 原地清零所有活跃状态（对象不变，调度器与候选仍持有同一引用）；
 * {@link #retain(List, int, long)} 只在新装配成功注入后调用，淘汰不再活跃的身份与参数组合。</p>
 */
public final class UpstreamStateRegistry {

    private record HealthKey(String identity, int failureThreshold, long cooldownMs) {
    }

    private final Map<HealthKey, UpstreamHealth> healthByKey = new ConcurrentHashMap<>();
    private final Map<String, NodeMetrics> metricsByIdentity = new ConcurrentHashMap<>();

    /**
     * 计算节点身份序列：{@code authority#occurrence}。
     * 装配方（候选构建、指标复用、签名比对、retain）必须使用同一个 endpoints 列表以保证序列一致。
     */
    public static List<String> identitiesOf(List<UpstreamEndpoint> endpoints) {
        Map<String, Integer> seen = new HashMap<>();
        List<String> identities = new ArrayList<>(endpoints.size());
        for (UpstreamEndpoint endpoint : endpoints) {
            int occurrence = seen.merge(endpoint.authority(), 1, Integer::sum) - 1;
            identities.add(endpoint.authority() + "#" + occurrence);
        }
        return identities;
    }

    /** 节点签名：有序身份列表；增删或重排都会改变签名。 */
    public static List<String> signatureOf(List<UpstreamEndpoint> endpoints) {
        return identitiesOf(endpoints);
    }

    /** 取（或创建）该节点的熔断器。 */
    public UpstreamHealth healthFor(String identity, int failureThreshold, long cooldownMs) {
        if (identity == null || identity.isBlank()) {
            throw new IllegalArgumentException("identity 不能为空");
        }
        HealthKey key = new HealthKey(identity, failureThreshold, cooldownMs);
        return healthByKey.computeIfAbsent(key,
                ignored -> new UpstreamHealth(failureThreshold, cooldownMs));
    }

    /** 取（或创建）该节点的动态权重指标（NodeMetrics 参数当前固定，按身份直接复用）。 */
    public NodeMetrics metricsFor(String identity) {
        if (identity == null || identity.isBlank()) {
            throw new IllegalArgumentException("identity 不能为空");
        }
        return metricsByIdentity.computeIfAbsent(identity, NodeMetrics::new);
    }

    /**
     * 原地清零全部活跃节点的熔断计数与 RTT 积分。
     *
     * <p>不删除条目、不更换对象：候选与调度器持有的实例仍然有效，
     * 清零后立即生效（权重数组由调度器下一周期刷新）。</p>
     */
    public void reset() {
        healthByKey.values().forEach(UpstreamHealth::reset);
        metricsByIdentity.values().forEach(NodeMetrics::reset);
    }

    /**
     * 只保留本次装配实际使用的身份与参数组合（含清理参数变更后遗留的旧 key）。
     * 必须在新转发器成功注入流水线之后调用；构建/注入失败时不得调用。
     */
    public void retain(List<UpstreamEndpoint> liveEndpoints, int failureThreshold, long cooldownMs) {
        List<String> identities = identitiesOf(liveEndpoints);
        Set<HealthKey> liveKeys = new HashSet<>(identities.size());
        Set<String> liveIdentities = new HashSet<>(identities.size());
        for (String identity : identities) {
            liveKeys.add(new HealthKey(identity, failureThreshold, cooldownMs));
            liveIdentities.add(identity);
        }
        healthByKey.keySet().retainAll(liveKeys);
        metricsByIdentity.keySet().retainAll(liveIdentities);
    }

    /** 当前跟踪的熔断器条目数（含参数变更遗留的旧条目，retain 后归位）。 */
    public int trackedHealthCount() {
        return healthByKey.size();
    }

    /** 当前跟踪的动态权重指标条目数。 */
    public int trackedMetricsCount() {
        return metricsByIdentity.size();
    }

    /** 是否跟踪该身份。 */
    public boolean tracks(String identity) {
        return metricsByIdentity.containsKey(identity);
    }
}