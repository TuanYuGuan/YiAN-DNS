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

package com.example.dns.filter.client;

import com.example.dns.filter.rule.FilterRuleGroup;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * 用户档案注册表：default 档案 + 按客户端 IP/CIDR 绑定的档案。
 * 解析时先展开 default 组，再按绑定优先级升序叠加匹配档案的组（同 id 覆盖），
 * 使"用户专属名单覆盖全局名单"语义成立。
 */
public final class ClientProfileRegistry {

    private record Binding(ClientMatcher matcher, ClientProfile profile, int priority, int seq) {
    }

    private final ClientProfile defaultProfile;
    private final List<Binding> bindings;

    private ClientProfileRegistry(ClientProfile defaultProfile, List<Binding> bindings) {
        this.defaultProfile = defaultProfile;
        this.bindings = bindings;
    }

    public static Builder builder() {
        return new Builder();
    }

    public List<FilterRuleGroup> resolve(String clientAddress) {
        Map<String, FilterRuleGroup> merged = new LinkedHashMap<>();
        for (FilterRuleGroup group : defaultProfile.groups()) {
            merged.put(group.id(), group);
        }
        for (Binding binding : bindings) {
            if (binding.matcher().matches(clientAddress)) {
                for (FilterRuleGroup group : binding.profile().groups()) {
                    merged.put(group.id(), group);
                }
            }
        }
        return List.copyOf(merged.values());
    }

    public ClientProfile defaultProfile() {
        return defaultProfile;
    }

    public static final class Builder {

        private ClientProfile defaultProfile = ClientProfile.of("default");
        private final List<Binding> bindings = new ArrayList<>();
        private int seq;

        public Builder defaultProfile(ClientProfile profile) {
            this.defaultProfile = Objects.requireNonNull(profile, "profile");
            return this;
        }

        public Builder bind(ClientMatcher matcher, ClientProfile profile, int priority) {
            bindings.add(new Binding(Objects.requireNonNull(matcher, "matcher"),
                    Objects.requireNonNull(profile, "profile"), priority, seq++));
            return this;
        }

        public Builder bind(String clientSpec, ClientProfile profile, int priority) {
            return bind(ClientMatcher.of(clientSpec), profile, priority);
        }

        public ClientProfileRegistry build() {
            List<Binding> sorted = new ArrayList<>(bindings);
            sorted.sort(Comparator.comparingInt(Binding::priority)
                    .thenComparingInt(Binding::seq));
            return new ClientProfileRegistry(defaultProfile, List.copyOf(sorted));
        }
    }
}