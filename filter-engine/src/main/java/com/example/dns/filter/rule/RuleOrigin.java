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

package com.example.dns.filter.rule;

/**
 * 规则组来源归属，供 {@code FilterStage} 分段评估区分「本地配置」与「云端下发」。
 *
 * <ul>
 *   <li>{@link #LOCAL} —— 本地配置文件（{@code config.filter.*}）与客户端级规则；
 *       默认值，既有构造路径无需改动；</li>
 *   <li>{@link #CLOUD} —— 远程下发（{@code RuleService} 动态规则、API 规则源）：
 *       黑名单属强指令直接拦截，白名单与本地白名单同列放行优先层。</li>
 * </ul>
 */
public enum RuleOrigin {
    LOCAL,
    CLOUD
}