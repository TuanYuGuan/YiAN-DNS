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

import com.example.dns.filter.rule.RuleOrigin;

/**
 * 过滤引擎分段评估口径（七层判定流水线的第 1/2/4 层）。
 *
 * <p>{@link DnsHandlerPipeline} 按固定顺序逐段短路评估，<b>命中即返回、绝不向下穿透</b>：</p>
 * <ol>
 *   <li>{@link #LOCAL_ALLOWLIST} —— 本地白名单（{@code config.filter.allowlists}）
 *       与客户端白名单：命中直接放行，跳过黑名单、云端规则与全部 AI 判定；</li>
 *   <li>{@link #LOCAL_RULES} —— 本地黑名单（global/client-blocklist）与本地重写：
 *       命中直接拦截或改写；</li>
 *   <li>（第 3 层云端/AI 白名单由 {@code AiAllowlistUpdater} 在流水线内判定，
 *       不属于过滤引擎分段）</li>
 *   <li>{@link #CLOUD_ALLOWLIST} —— 云端下发的白名单组（{@code dynamic-allowlist}）；</li>
 *   <li>{@link #CLOUD_RULES} —— 云端下发的黑名单与重写组
 *       （{@code dynamic-blocklist}/{@code dynamic-rewrites}、API 规则源）：
 *       属强指令，命中即拦截，不受 AI 运行模式约束。</li>
 * </ol>
 *
 * <p><b>热路径</b>：每段是一次域名后缀树匹配（无锁、不可变快照），微秒级；
 * 命中即返回，正常放行流量最多走完四段。</p>
 */
public enum FilterStage {

    /** 第 1 层：本地白名单（配置文件 + 客户端白名单）。 */
    LOCAL_ALLOWLIST(RuleOrigin.LOCAL),

    /** 第 2 层：本地黑名单与本地重写。 */
    LOCAL_RULES(RuleOrigin.LOCAL),

    /** 第 3 层引擎侧：云端下发白名单组（与 AI 云白名单同层）。 */
    CLOUD_ALLOWLIST(RuleOrigin.CLOUD),

    /** 第 4 层：云端下发黑名单/重写（强指令，无视 AI 运行模式）。 */
    CLOUD_RULES(RuleOrigin.CLOUD);

    private final RuleOrigin origin;

    FilterStage(RuleOrigin origin) {
        this.origin = origin;
    }

    /** 本段命中的规则组归属（本地配置 vs 云端下发）。 */
    public RuleOrigin origin() {
        return origin;
    }
}