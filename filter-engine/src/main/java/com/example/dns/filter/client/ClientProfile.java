package com.example.dns.filter.client;

import com.example.dns.filter.rule.FilterRuleGroup;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * 用户过滤档案：一个逻辑用户（或默认策略）绑定的规则组集合。
 */
public final class ClientProfile {

    private final String id;
    private final List<FilterRuleGroup> groups;

    private ClientProfile(String id, List<FilterRuleGroup> groups) {
        this.id = id;
        this.groups = groups;
    }

    public static ClientProfile of(String id, FilterRuleGroup... groups) {
        return of(id, Arrays.asList(groups));
    }

    public static ClientProfile of(String id, List<FilterRuleGroup> groups) {
        Objects.requireNonNull(id, "id");
        List<FilterRuleGroup> copy = List.copyOf(new ArrayList<>(Objects.requireNonNull(groups, "groups")));
        return new ClientProfile(id, copy);
    }

    public String id() {
        return id;
    }

    public List<FilterRuleGroup> groups() {
        return groups;
    }
}