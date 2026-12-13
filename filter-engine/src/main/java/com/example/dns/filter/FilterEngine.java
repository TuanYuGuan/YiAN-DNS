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

package com.example.dns.filter;

import com.example.dns.api.DnsRequest;

/**
 * DNS 过滤引擎门面。
 * 旧接口 evaluate(String) 保留兼容；新代码使用 evaluate(DnsRequest) 获得
 * NXDOMAIN / 自定义 IP 重写等完整动作语义与按用户档案解析能力。
 */
public interface FilterEngine {

    FilterDecision evaluate(String normalizedQname);

    default FilterResult evaluate(DnsRequest request) {
        FilterDecision decision = evaluate(request.normalizedQname());
        return decision == FilterDecision.BLOCK
                ? FilterResult.blockedNx()
                : FilterResult.allowed();
    }

    /**
     * 分段评估（七层判定流水线专用）：只在指定 {@link FilterStage} 覆盖的规则组内匹配，
     * 命中返回该段结果，未命中返回 {@link FilterResult#allowed()} 交由流水线下一段继续。
     *
     * <p>默认实现按段退化（白名单段恒放行、规则段走整体评估），供仅实现旧接口的
     * 引擎兼容；{@code UserAwareFilterEngine} 与 {@code InMemoryFilterEngine} 覆盖为精确分段。</p>
     *
     * @param request 当前查询（非 null）
     * @param stage   判定层级（本地/云端 × 白名单/规则）
     * @return 本段命中结果；未命中恒为 {@code allowed()}（matchedRule 为 null）
     */
    default FilterResult evaluateStage(DnsRequest request, FilterStage stage) {
        if (stage == FilterStage.LOCAL_ALLOWLIST || stage == FilterStage.CLOUD_ALLOWLIST) {
            return FilterResult.allowed();
        }
        return evaluate(request);
    }

    void reload();
}