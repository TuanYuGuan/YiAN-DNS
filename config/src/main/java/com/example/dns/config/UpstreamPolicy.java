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

package com.example.dns.config;

import java.util.Locale;
import java.util.Set;

/**
 * 上游查询方式配置（设置 → DNS 服务 → 上游查询方式），支持运行期热更新。
 *
 * <p>对外提供三种方式：
 * {@code ROUND_ROBIN}（负载均衡，一次查询一台上游服务器）、
 * {@code TREND_PREDICTION}（趋势预测，基于 RTT 趋势/代价能量动态加权选择上游）、
 * {@code PARALLEL}（并行请求，同时查询所有上游服务器取最快应答）。
 * 旧配置中的 SEQUENTIAL/RANDOM/PRIORITY/FAILOVER 自动归一为 ROUND_ROBIN。</p>
 */
public record UpstreamPolicy(String strategy, boolean resetStateOnUpdate) {

    /** 负载均衡：一次查询一台上游服务器（原有轮询策略，行为不改变）。 */
    public static final String LOAD_BALANCE = "ROUND_ROBIN";

    /** 趋势预测：基于代价能量函数 + Softmax 动态权重，用 SWRR 平滑选路。 */
    public static final String TREND_PREDICTION = "TREND_PREDICTION";

    /** 并行请求：同时查询所有上游服务器，使用并行查询加速解析。 */
    public static final String PARALLEL = "PARALLEL";

    public static final String DEFAULT_STRATEGY = LOAD_BALANCE;

    public static final Set<String> SUPPORTED_STRATEGIES =
            Set.of(LOAD_BALANCE, TREND_PREDICTION, PARALLEL);

    private static final Set<String> LEGACY_STRATEGIES =
            Set.of("SEQUENTIAL", "RANDOM", "PRIORITY", "FAILOVER");

    /** 旧 1 参构造器：默认不在保存配置时重置上游状态。 */
    public UpstreamPolicy(String strategy) {
        this(strategy, false);
    }

    public UpstreamPolicy {
        strategy = strategy == null || strategy.isBlank()
                ? DEFAULT_STRATEGY : strategy.trim().toUpperCase(Locale.ROOT);
        if (LEGACY_STRATEGIES.contains(strategy)) {
            strategy = LOAD_BALANCE;
        }
    }

    public boolean isSupported() {
        return SUPPORTED_STRATEGIES.contains(strategy);
    }

    public static UpstreamPolicy defaults() {
        return new UpstreamPolicy(DEFAULT_STRATEGY, false);
    }
}