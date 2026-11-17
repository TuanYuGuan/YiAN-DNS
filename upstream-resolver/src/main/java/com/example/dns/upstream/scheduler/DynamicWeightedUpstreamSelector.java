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

import com.example.dns.api.DnsRequest;
import com.example.dns.upstream.UpstreamCandidate;
import com.example.dns.upstream.selector.UpstreamSelector;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicIntegerArray;

/**
 * 基于 {@link SmoothWeightedRoundRobinRouter} 的上游选择器：主链路直接读取
 * {@link DynamicWeightScheduler} 发布的权重数组，无锁选出首选节点。
 *
 * <p>返回的候选顺序：</p>
 * <ol>
 *   <li>SWRR 选出的节点固定放在第 1 位（正常首选）；</li>
 *   <li>其余节点按发布权重降序排列（权重相同保持配置原序），作为 failover 备用队列；</li>
 *   <li>权重为 0 的节点（熔断）自然沉到队尾，由 {@code UpstreamForwarder} 在尝试阶段跳过。</li>
 * </ol>
 *
 * <p>当 {@link SmoothWeightedRoundRobinRouter#select()} 返回 {@code -1}
 * （全部节点熔断或权重全为 0）时，返回配置原序列表作为绝对兜底，
 * 不抛异常，保持既有 {@code UpstreamForwarder} 的“全部熔断 → UPSTREAM_FAILURE”
 * 降级语义不变。</p>
 *
 * <p>并发：本类不持有锁。{@link #candidates(DnsRequest)} 只读取
 * {@link AtomicIntegerArray} 并调用无锁 SWRR，可在任意查询虚拟线程上并发执行。</p>
 */
public final class DynamicWeightedUpstreamSelector implements UpstreamSelector {

    private final List<UpstreamCandidate> candidates;
    private final SmoothWeightedRoundRobinRouter router;
    private final AtomicIntegerArray weights;

    /**
     * @param candidates 上游候选，顺序必须与发布权重数组下标一致
     * @param router     SWRR 路由器
     * @param weights    调度器发布的权重数组（0~100），只读
     */
    public DynamicWeightedUpstreamSelector(List<UpstreamCandidate> candidates,
                                           SmoothWeightedRoundRobinRouter router,
                                           AtomicIntegerArray weights) {
        if (candidates == null || candidates.isEmpty()) {
            throw new IllegalArgumentException("candidates 不能为空");
        }
        Objects.requireNonNull(router, "router");
        Objects.requireNonNull(weights, "weights");
        if (weights.length() != candidates.size()) {
            throw new IllegalArgumentException("权重数组长度与候选数量不一致: "
                    + weights.length() + " != " + candidates.size());
        }
        this.candidates = List.copyOf(candidates);
        this.router = router;
        this.weights = weights;
    }

    @Override
    public List<UpstreamCandidate> candidates(DnsRequest request) {
        int size = candidates.size();
        int first = router.select();
        if (first < 0) {
            return candidates;
        }

        int[] weightSnapshot = new int[size];
        for (int i = 0; i < size; i++) {
            weightSnapshot[i] = weights.get(i);
        }

        int[] order = new int[size];
        order[0] = first;
        int filled = 1;
        for (int i = 0; i < size; i++) {
            if (i == first) {
                continue;
            }
            int weight = weightSnapshot[i];
            int position = filled;
            // 首位是 SWRR 选中节点，不参与降序插入；相等权重保持原下标顺序（稳定）
            while (position > 1 && weightSnapshot[order[position - 1]] < weight) {
                order[position] = order[position - 1];
                position--;
            }
            order[position] = i;
            filled++;
        }

        List<UpstreamCandidate> ordered = new ArrayList<>(size);
        for (int index : order) {
            ordered.add(candidates.get(index));
        }
        return ordered;
    }
}