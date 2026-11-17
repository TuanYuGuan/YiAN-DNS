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

package com.example.dns.proxy.concurrent;

/**
 * 预测性虚拟线程并发闸门的不可变数学快照。
 *
 * <p>该 record 同时保存：</p>
 * <ul>
 *   <li>原始采样负载 {@code C(t)} 与平滑值 {@code EMA(t)}；</li>
 *   <li>一阶导 {@code v(t)}、二阶导 {@code a(t)}、三阶导 {@code jerk(t)}；</li>
 *   <li>噪声判定所用的标准差 {@code σ}；</li>
 *   <li>泰勒预测值、拉格朗日余项上界与最终安全红线；</li>
 *   <li>工程层换算出的许可上限与许可目标。</li>
 * </ul>
 *
 * <p>所有字段均为基本类型或不可变类型，可安全地通过 {@code volatile} 引用发布给
 * 任意数量的准入线程读取。</p>
 *
 * @param sequence             采样序号，冷启动快照为 0
 * @param sampledAtMillis      采样时刻（{@link System#currentTimeMillis()}），冷启动快照为 0
 * @param observedLoad         原始负载采样值 {@code C(t) = 活跃虚拟线程数 + 任务积压数}
 * @param ema                  指数移动平均 {@code EMA(t)}
 * @param velocity             一阶离散导数 {@code v(t)}
 * @param acceleration         二阶离散导数 {@code a(t)}
 * @param jerk                 三阶离散导数 {@code jerk(t)}
 * @param standardDeviation    最近 N=5 个原始采样点的总体标准差 {@code σ}
 * @param noiseDominated       是否因 {@code σ > NOISE_THRESHOLD} 触发皮亚诺降阶
 * @param predictedLoad        5 秒后的预测负载
 * @param observedMaxJerk      滑动窗口内观测到的 {@code M = max(|jerk(t)|)}
 * @param effectiveMaxJerk     经过 {@code Math.min(M, MAX_JERK_LIMIT)} 防御后的 M
 * @param lagrangeErrorBound   二阶展开的拉格朗日余项上界 {@code R_bound}
 * @param safetyThreshold      预测红线 {@code max(MAX_VIRTUAL_THREADS - R_bound, MIN_SAFETY_THRESHOLD)}
 * @param safetyPermitLimit    工程层：红线向下取整后的许可硬上限
 * @param targetPermits        工程层：由预测负载换算出的许可目标（已钳制在安全区间内）
 * @param maxVirtualThreads    构建时配置的最大虚拟线程数
 * @param minSafetyThreshold   构建时配置的最小安全阈值
 */
public record CapacityForecast(
        long sequence,
        long sampledAtMillis,
        int observedLoad,
        double ema,
        double velocity,
        double acceleration,
        double jerk,
        double standardDeviation,
        boolean noiseDominated,
        double predictedLoad,
        double observedMaxJerk,
        double effectiveMaxJerk,
        double lagrangeErrorBound,
        double safetyThreshold,
        int safetyPermitLimit,
        int targetPermits,
        int maxVirtualThreads,
        int minSafetyThreshold) {

    /**
     * 预测负载是否处于上升趋势。
     *
     * @return {@code v(t) > 0} 时返回 true
     */
    public boolean rising() {
        return velocity > 0.0;
    }

    /**
     * 预测负载是否处于加速上升阶段。
     *
     * @return {@code a(t) > 0} 时返回 true
     */
    public boolean accelerating() {
        return acceleration > 0.0;
    }

    /**
     * 许可目标是否已经顶到安全红线。
     *
     * @return 目标等于硬上限时返回 true
     */
    public boolean atSafetyLimit() {
        return targetPermits >= safetyPermitLimit;
    }
}