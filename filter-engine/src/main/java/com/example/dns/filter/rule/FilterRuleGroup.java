package com.example.dns.filter.rule;

import com.example.dns.api.RecordType;
import com.example.dns.filter.FilterAction;
import com.example.dns.filter.index.CompiledRules;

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
    private final int priority;
    private final int rewriteTtl;
    private final CompiledRules compiled;

    private FilterRuleGroup(String id, String name, RuleGroupType type,
                            int priority, int rewriteTtl, CompiledRules compiled) {
        this.id = id;
        this.name = name;
        this.type = type;
        this.priority = priority;
        this.rewriteTtl = rewriteTtl;
        this.compiled = compiled;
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
                if (target.indexOf(':') >= 0) {
                    yield FilterAction.rewriteAaaa(target, rewriteTtl);
                }
                if (isIpv4Literal(target)) {
                    yield FilterAction.rewriteA(target, rewriteTtl);
                }
                yield FilterAction.customCname(target, rewriteTtl);
            }
        };
    }

    private static boolean isIpv4Literal(String value) {
        String[] parts = value.split("\\.");
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
            }
            if (Integer.parseInt(part) > 255) {
                return false;
            }
        }
        return true;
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

    public int priority() {
        return priority;
    }

    public int ruleCount() {
        return compiled.size();
    }

    public static final class Builder {

        private final String id;
        private String name;
        private RuleGroupType type = RuleGroupType.BLOCKLIST;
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
            return new FilterRuleGroup(id, name, type, priority, rewriteTtl,
                    CompiledRules.compile(rules));
        }
    }
}