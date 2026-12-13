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
import com.example.dns.api.RecordType;
import com.example.dns.core.util.DomainName;
import com.example.dns.filter.client.ClientMatcher;
import com.example.dns.filter.client.ClientProfile;
import com.example.dns.filter.client.ClientProfileRegistry;
import com.example.dns.filter.rule.FilterMatch;
import com.example.dns.filter.rule.FilterRuleGroup;
import com.example.dns.filter.rule.RuleGroupType;
import com.example.dns.filter.rule.RuleOrigin;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * 用户感知过滤引擎（类 AdGuard Home）。
 * 评估顺序：important 黑名单 → 白名单/例外 → 重写 → 普通黑名单 → 默认放行。
 * 组间按 priority 大者优先；同组内域名树最具体规则优先，正则兜底。
 * 规则集构建后不可变，查询路径无锁；统计用 LongAdder 低竞争计数。
 */
public final class UserAwareFilterEngine implements FilterEngine {

    private final ClientProfileRegistry registry;
    private final FilterStats stats = new FilterStats();

    public UserAwareFilterEngine(ClientProfileRegistry registry) {
        this.registry = Objects.requireNonNull(registry, "registry");
    }

    public static Builder builder() {
        return new Builder();
    }

    @Override
    public FilterDecision evaluate(String normalizedQname) {
        FilterResult result = evaluateFor(normalizedQname, RecordType.A, "*");
        return result.isBlocked() ? FilterDecision.BLOCK : FilterDecision.ALLOW;
    }

    @Override
    public FilterResult evaluate(DnsRequest request) {
        return evaluateFor(request.normalizedQname(), request.qtype(), request.clientAddress());
    }

    /**
     * 分段评估（七层判定流水线的第 1/2/4 层）：只在本段归属的规则组内匹配。
     *
     * <p>本地段只看 {@link RuleOrigin#LOCAL} 组、云端段只看 {@link RuleOrigin#CLOUD} 组，
     * 组内顺序沿用既有语义（重要黑名单 → 重写 → 普通黑名单 / 白名单例外）。
     * 与整体 {@link #evaluate(DnsRequest)} 的差异仅在「跨来源次序」交由流水线编排：
     * 白名单段永远先于任何黑名单段被评估。</p>
     */
    @Override
    public FilterResult evaluateStage(DnsRequest request, FilterStage stage) {
        return evaluateStage(request.normalizedQname(), request.qtype(),
                request.clientAddress(), stage);
    }

    /** 分段评估入口（qname 形态，供测试与旧调用方使用）。 */
    public FilterResult evaluateStage(String qname, RecordType qtype,
                                      String clientAddress, FilterStage stage) {
        String q = DomainName.normalize(qname);
        stats.recordEvaluation();
        if (q.isEmpty()) {
            stats.recordAllowed();
            return FilterResult.allowed();
        }
        String client = clientAddress == null || clientAddress.isEmpty() ? "*" : clientAddress;
        List<FilterRuleGroup> groups = registry.resolve(client);
        RuleOrigin origin = stage.origin();
        FilterMatch m;
        switch (stage) {
            case LOCAL_ALLOWLIST, CLOUD_ALLOWLIST -> {
                m = find(groups, RuleGroupType.ALLOWLIST, q, qtype, client, null, false, origin);
                if (m != null) {
                    stats.recordAllowed(m.group().id());
                    return FilterResult.allowedBy(m.rule().pattern(), m.group().id());
                }
                stats.recordAllowed();
                return FilterResult.allowed();
            }
            default -> {
                m = find(groups, RuleGroupType.BLOCKLIST, q, qtype, client, true, true, origin);
                if (m != null) {
                    return onBlocked(m);
                }
                m = find(groups, RuleGroupType.REWRITE, q, qtype, client, null, false, origin);
                if (m != null) {
                    stats.recordRewritten(m.group().id());
                    return FilterResult.blockedBy(m.action(), m.rule().pattern(),
                            m.group().id(), m.rule().raw());
                }
                m = find(groups, RuleGroupType.BLOCKLIST, q, qtype, client, false, true, origin);
                if (m != null) {
                    return onBlocked(m);
                }
                stats.recordAllowed();
                return FilterResult.allowed();
            }
        }
    }

    public FilterResult evaluateFor(String qname, RecordType qtype, String clientAddress) {
        String q = DomainName.normalize(qname);
        stats.recordEvaluation();
        if (q.isEmpty()) {
            stats.recordAllowed();
            return FilterResult.allowed();
        }
        String client = clientAddress == null || clientAddress.isEmpty() ? "*" : clientAddress;
        List<FilterRuleGroup> groups = registry.resolve(client);

        FilterMatch m = find(groups, RuleGroupType.BLOCKLIST, q, qtype, client, true, true, null);
        if (m != null) {
            return onBlocked(m);
        }
        m = find(groups, RuleGroupType.ALLOWLIST, q, qtype, client, null, false, null);
        if (m != null) {
            stats.recordAllowed(m.group().id());
            return FilterResult.allowedBy(m.rule().pattern(), m.group().id());
        }
        m = find(groups, RuleGroupType.REWRITE, q, qtype, client, null, false, null);
        if (m != null) {
            stats.recordRewritten(m.group().id());
            return FilterResult.blockedBy(m.action(), m.rule().pattern(),
                    m.group().id(), m.rule().raw());
        }
        m = find(groups, RuleGroupType.BLOCKLIST, q, qtype, client, false, true, null);
        if (m != null) {
            return onBlocked(m);
        }
        stats.recordAllowed();
        return FilterResult.allowed();
    }

    private FilterResult onBlocked(FilterMatch m) {
        stats.recordBlocked(m.group().id());
        return FilterResult.blockedBy(m.action(), m.rule().pattern(),
                m.group().id(), m.rule().raw());
    }

    private FilterMatch find(List<FilterRuleGroup> groups, RuleGroupType type,
                             String qname, RecordType qtype, String clientAddress,
                             Boolean importantOnly, boolean skipException,
                             RuleOrigin origin) {
        FilterMatch best = null;
        for (FilterRuleGroup group : groups) {
            if (group.type() != type) {
                continue;
            }
            // 分段评估按规则组来源过滤：本地段只看本地组，云端段只看下发组
            if (origin != null && group.origin() != origin) {
                continue;
            }
            for (boolean important : importantCandidates(importantOnly)) {
                FilterMatch m = group.findBest(qname, qtype, clientAddress, important, skipException);
                if (m == null) {
                    continue;
                }
                if (best == null || group.priority() > best.group().priority()) {
                    best = m;
                }
                break;
            }
        }
        return best;
    }

    private static boolean[] importantCandidates(Boolean importantOnly) {
        if (importantOnly == null) {
            return new boolean[]{false, true};
        }
        return new boolean[]{importantOnly};
    }

    @Override
    public void reload() {
        // 规则集不可变：重载通过 Builder 重建引擎实例完成
    }

    public FilterStats.Snapshot stats() {
        return stats.snapshot();
    }

    public ClientProfileRegistry registry() {
        return registry;
    }

    public static final class Builder {

        private final List<FilterRuleGroup> defaultGroups = new ArrayList<>();
        private final List<Binding> bindings = new ArrayList<>();

        private record Binding(ClientMatcher matcher, ClientProfile profile, int priority) {
        }

        public Builder addGroup(FilterRuleGroup group) {
            defaultGroups.add(Objects.requireNonNull(group, "group"));
            return this;
        }

        public Builder addClient(String clientSpec, FilterRuleGroup... groups) {
            return addClientProfile(clientSpec,
                    ClientProfile.of("profile-" + clientSpec, groups), 100);
        }

        public Builder addClientProfile(String clientSpec, ClientProfile profile, int priority) {
            bindings.add(new Binding(ClientMatcher.of(clientSpec),
                    Objects.requireNonNull(profile, "profile"), priority));
            return this;
        }

        public UserAwareFilterEngine build() {
            ClientProfileRegistry.Builder registryBuilder = ClientProfileRegistry.builder()
                    .defaultProfile(ClientProfile.of("default", defaultGroups));
            for (Binding binding : bindings) {
                registryBuilder.bind(binding.matcher(), binding.profile(), binding.priority());
            }
            return new UserAwareFilterEngine(registryBuilder.build());
        }
    }
}