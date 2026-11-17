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

package com.example.dns.upstream;


/**
 * 多上游查询方式。
 *
 * <ul>
 *   <li>{@link #SEQUENTIAL}：严格按配置顺序逐个尝试，失败切换下一个；</li>
 *   <li>{@link #ROUND_ROBIN}：按配置顺序轮换起点，在健康上游间分摊查询；</li>
 *   <li>{@link #RANDOM}：每次随机打乱顺序后逐个尝试；</li>
 *   <li>{@link #PARALLEL}：同时向所有健康上游发起查询，采用最先返回的成功应答；</li>
 *   <li>{@link #PRIORITY}：按 priority 分组，组内轮询，当前组不可用时降级到下一组；</li>
 *   <li>{@link #FAILOVER}：按 priority 升序固定顺序尝试，健康候选在前、熔断候选垫底；</li>
 *   <li>{@link #TREND_PREDICTION}：趋势预测，由
 *       {@code com.example.dns.upstream.scheduler} 的代价能量 + Softmax 动态权重
 *       驱动 SWRR 选路；未注入调度器时退化为 {@link #ROUND_ROBIN} 语义。</li>
 * </ul>
 */
public enum LoadBalanceStrategy {
    SEQUENTIAL,
    ROUND_ROBIN,
    RANDOM,
    PARALLEL,
    PRIORITY,
    FAILOVER,
    TREND_PREDICTION;

    /** 配置字符串 → 枚举：识别 PARALLEL 与 TREND_PREDICTION，其余一律按负载均衡处理。 */
    public static LoadBalanceStrategy fromConfig(String value) {
        if (value == null || value.isBlank()) {
            return ROUND_ROBIN;
        }
        String normalized = value.trim();
        if ("PARALLEL".equalsIgnoreCase(normalized)) {
            return PARALLEL;
        }
        if ("TREND_PREDICTION".equalsIgnoreCase(normalized)) {
            return TREND_PREDICTION;
        }
        return ROUND_ROBIN;
    }
}