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

import java.util.Objects;

/**
 * 过滤评估结果：放行（含白名单命中）或拦截（携带具体响应动作）。
 */
public sealed interface FilterResult {

    record Allowed(String matchedRule, String groupName) implements FilterResult {
    }

    record Blocked(FilterAction action, String matchedRule, String groupName, String ruleText)
            implements FilterResult {
        public Blocked {
            Objects.requireNonNull(action, "action");
        }
    }

    static FilterResult allowed() {
        return new Allowed(null, null);
    }

    static FilterResult allowedBy(String rule, String groupName) {
        return new Allowed(rule, groupName);
    }

    static FilterResult blockedBy(FilterAction action, String rule, String groupName, String ruleText) {
        return new Blocked(action, rule, groupName, ruleText);
    }

    static FilterResult blockedNx() {
        return new Blocked(FilterAction.nxdomain(), null, null, null);
    }

    default boolean isBlocked() {
        return this instanceof Blocked;
    }
}