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

import com.example.dns.api.RecordType;
import com.example.dns.filter.FilterAction;
import com.example.dns.filter.index.CompiledRules;
import com.example.dns.filter.parse.RewriteValidator;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * 规则组：同一批规则的编译单元，持有组类型与组间优先级。
 * 构建后索引不可变；组间比较依据 priority 数值大者优先。
 */
public final class FilterRuleGroup {

    public static final int DEFAULT_REWRITE_TTL = 60;

    private final String id;
    private final String name;
    private final RuleGroupType type;
    private final RuleOrigin origin;
    private final int priority;
    private final int rewriteTtl;
    private final CompiledRules compiled;
    private final List<String> warnings;

    private FilterRuleGroup(String id, String name, RuleGroupType type, RuleOrigin origin,
                            int priority, int rewriteTtl, CompiledRules compiled,
                            List<String> warnings) {
        this.id = id;
        this.name = name;
        this.type = type;
        this.origin = origin;
        this.priority = priority;
        this.rewriteTtl = rewriteTtl;
        this.compiled = compiled;
        this.warnings = warnings == null ? List.of() : List.copyOf(warnings);

    }

    public static Builder builder(String id) {
        return new Builder(id);
    }

    public FilterMatch findBest(String qname, RecordType qtype, String clientAddress,
                                boolean important, boolean skipException) {
        FilterRule rule = compiled.find(qname, qtype, clientAddress, important);
        if (rule == null) {
            return null;
        }
        if (skipException && rule.exception()) {
            return null;
        }
        return new FilterMatch(rule, this, deriveAction(rule));
    }

    private FilterAction deriveAction(FilterRule rule) {
        return switch (type) {
            case ALLOWLIST -> FilterAction.pass();
            case BLOCKLIST -> FilterAction.nxdomain();
            case REWRITE -> {
                String target = rule.rewriteTarget();
                if (target == null || target.isEmpty()) {
                    yield FilterAction.nxdomain();
                }
                try {
                    RewriteValidator.Target parsed =
                            RewriteValidator.parseTarget(rule.pattern(), target);
                    yield switch (parsed.kind()) {
                        case IPV4 -> FilterAction.rewriteA(parsed.value(), rewriteTtl);
                        case IPV6 -> FilterAction.rewriteAaaa(parsed.value(), rewriteTtl);
                        case CNAME -> FilterAction.customCname(parsed.value(), rewriteTtl);
                    };
                } catch (IllegalArgumentException e) {
                    yield FilterAction.nxdomain();
                }
            }
        };
    }

    public String id() {
        return id;
    }

    public String name() {
        return name;
    }

    public RuleGroupType type() {
        return type;
    }

    /** 规则组来源：本地配置（默认）或云端下发，供 {@code FilterStage} 分段评估过滤。 */
    public RuleOrigin origin() {
        return origin;
    }

    public int priority() {
        return priority;
    }

    public int ruleCount() {
        return compiled.size();
    }

    /** 构建期丢弃的非法/环路重写规则说明（不可变）。 */
    public List<String> warnings() {
        return warnings;
    }

    public static final class Builder {

        private final String id;
        private String name;
        private RuleGroupType type = RuleGroupType.BLOCKLIST;
        private RuleOrigin origin = RuleOrigin.LOCAL;
        private int priority;
        private int rewriteTtl = DEFAULT_REWRITE_TTL;
        private final List<FilterRule> rules = new ArrayList<>();

        private Builder(String id) {
            this.id = Objects.requireNonNull(id, "id");
            this.name = id;
        }

        public Builder name(String name) {
            this.name = Objects.requireNonNull(name, "name");
            return this;
        }

        public Builder type(RuleGroupType type) {
            this.type = Objects.requireNonNull(type, "type");
            return this;
        }

        /** 标记规则组来源（云端下发组必须标 {@link RuleOrigin#CLOUD}），缺省为本地配置。 */
        public Builder origin(RuleOrigin origin) {
            this.origin = Objects.requireNonNull(origin, "origin");
            return this;
        }

        public Builder priority(int priority) {
            this.priority = priority;
            return this;
        }

        public Builder rewriteTtl(int rewriteTtl) {
            this.rewriteTtl = rewriteTtl;
            return this;
        }

        public Builder addRule(FilterRule rule) {
            rules.add(Objects.requireNonNull(rule, "rule"));
            return this;
        }

        public Builder addRules(Collection<FilterRule> batch) {
            for (FilterRule rule : batch) {
                addRule(rule);
            }
            return this;
        }

        public FilterRuleGroup build() {

            Collection<FilterRule> effective = rules;
            List<String> warnings = List.of();
            if (type == RuleGroupType.REWRITE) {
                RewriteCycleDetector.SanitizeResult result = RewriteCycleDetector.sanitize(rules);
                effective = result.rules();
                warnings = result.warnings();
            }
            return new FilterRuleGroup(id, name, type, origin, priority, rewriteTtl,
                    CompiledRules.compile(effective), warnings);
        }
    }
}