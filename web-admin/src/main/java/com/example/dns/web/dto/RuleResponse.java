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

package com.example.dns.web.dto;

/**
 * 规则写入响应：accepted=false 时 message 说明原因；
 * rewriteRuleCount / customRuleCount 为当前本地重写、自定义规则数
 * （远程规则数见 /api/rules/sources）。
 */
public record RuleResponse(
        boolean accepted,
        String group,
        int addedRules,
        int blockRuleCount,
        int allowRuleCount,
        int rewriteRuleCount,
        int customRuleCount,
        String message
) {
    /** 兼容旧 7 参调用。 */
    public RuleResponse(boolean accepted, String group, int addedRules,
                        int blockRuleCount, int allowRuleCount,
                        int rewriteRuleCount, String message) {
        this(accepted, group, addedRules, blockRuleCount, allowRuleCount,
                rewriteRuleCount, 0, message);
    }

    /** 兼容更早的 6 参调用。 */
    public RuleResponse(boolean accepted, String group, int addedRules,
                        int blockRuleCount, int allowRuleCount, String message) {
        this(accepted, group, addedRules, blockRuleCount, allowRuleCount, 0, 0, message);
    }
}