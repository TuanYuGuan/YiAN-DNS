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