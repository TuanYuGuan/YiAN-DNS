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
import java.util.concurrent.atomic.AtomicIntegerArray;

/**
 * Nginx 平滑加权轮询（Smooth Weighted Round-Round，SWRR）路由器。
 *
 * <p>直接读取 {@link DynamicWeightScheduler#weights()} 发布的
 * {@link AtomicIntegerArray}（0~100），不持有任何锁，主请求链路调用
 * {@link #select()} 即完成一次选路。</p>
 *
 * <h2>算法（与 Nginx upstream 的 smooth weighted round-robin 等价）</h2>
 * <ol>
 *   <li>每个节点维护当前权重 {@code current[i]}；</li>
 *   <li>每轮先给每个可用节点 {@code current[i] += weight[i]}；</li>
 *   <li>选出 {@code current} 最大的节点；</li>
 *   <li>对被选节点执行 {@code current[best] -= totalWeight}。</li>
 * </ol>
 * <p>这样高权重节点不会被连续扎堆选中，而是被平滑地穿插到整个序列中；
 * 任意连续区间内的被选比例收敛到权重比。</p>
 *
 * <h2>并发语义（无锁近似平滑）</h2>
 * <p>查询线程可能并发调用 {@link #select()}。每次调用对每个节点做
 * {@code addAndGet}，再对被选节点做一次负向 {@code addAndGet}，因此
 * <strong>所有当前权重之和严格守恒</strong>（每次调用净变化恒为 0），长期比例严格正确。
 * 但“选出最大者”与“扣减总权重”不是同一个原子操作，并发交错会让瞬时平滑性弱化，
 * 不影响长期公平性；这是在高并发读路径上避免全局锁的有意取舍。</p>
 *
 * <p>权重为 0 的节点（被 {@link BackoffController} 熔断，或 Softmax 量化后为 0）
 * 不参与选路，其当前权重被归零，避免恢复瞬间因历史欠账被连续选中。
 * 若某一轮所有节点权重都为 0，{@link #select()} 返回 {@code -1}。</p>
 */
public final class SmoothWeightedRoundRobinRouter {

    private final AtomicIntegerArray publishedWeights;
    private final AtomicIntegerArray currentWeights;

    /**
     * @param publishedWeights 调度器发布的权重数组（0~100），不能为空
     */
    public SmoothWeightedRoundRobinRouter(AtomicIntegerArray publishedWeights) {
        this.publishedWeights = Objects.requireNonNull(publishedWeights, "publishedWeights");
        this.currentWeights = new AtomicIntegerArray(publishedWeights.length());
    }

    /**
     * 执行一次平滑加权轮询，返回被选中节点下标。
     *
     * <p>无锁：先快照一次权重（保证本轮总权重与增量一致），再逐节点累加并选最大。
     * 权重快照为长度为节点数的小数组，分配成本可忽略；如需零分配可改为线程局部复用。</p>
     *
     * @return 节点下标；所有节点权重均不大于 0 时返回 {@code -1}
     */
    public int select() {
        int size = publishedWeights.length();
        int[] weights = new int[size];
        int total = 0;
        for (int i = 0; i < size; i++) {
            int weight = publishedWeights.get(i);
            if (weight > 0) {
                weights[i] = weight;
                total += weight;
            } else {
                weights[i] = 0;
                currentWeights.set(i, 0);
            }
        }
        if (total <= 0) {
            return -1;
        }

        int best = -1;
        int bestCurrent = Integer.MIN_VALUE;
        for (int i = 0; i < size; i++) {
            if (weights[i] <= 0) {
                continue;
            }
            int current = currentWeights.addAndGet(i, weights[i]);
            if (current > bestCurrent) {
                bestCurrent = current;
                best = i;
            }
        }
        if (best < 0) {
            return -1;
        }
        currentWeights.addAndGet(best, -total);
        return best;
    }

    /** 节点数量（与发布权重数组长度一致）。 */
    public int nodeCount() {
        return publishedWeights.length();
    }

    /** 读取指定节点当前平滑权重（观测用）。 */
    public int currentWeight(int index) {
        return currentWeights.get(index);
    }

    /** 清零全部平滑权重（运维重置/权重结构变更后调用）。 */
    public void resetCurrentWeights() {
        for (int i = 0; i < currentWeights.length(); i++) {
            currentWeights.set(i, 0);
        }
    }

    /** 发布权重数组引用（只读）。 */
    public AtomicIntegerArray publishedWeights() {
        return publishedWeights;
    }
}