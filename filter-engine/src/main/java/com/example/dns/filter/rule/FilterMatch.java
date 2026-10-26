package com.example.dns.filter.rule;

import com.example.dns.filter.FilterAction;

import java.util.Objects;

/**
 * 规则命中结果：规则 + 所属组 + 派生的响应动作。
 */
public record FilterMatch(FilterRule rule, FilterRuleGroup group, FilterAction action) {

    public FilterMatch {
        Objects.requireNonNull(rule, "rule");
        Objects.requireNonNull(group, "group");
        Objects.requireNonNull(action, "action");
    }
}