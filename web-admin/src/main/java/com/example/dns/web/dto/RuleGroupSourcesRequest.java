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

import java.util.ArrayList;
import java.util.List;

/**
 * PUT /api/rules/sources：同步某个列表组的上游地址集合与自动更新时长。
 * intervalSeconds=0 表示关闭自动更新（手动“更新列表”仍可用）。
 * 优先使用 sources（含名称）；兼容旧客户端提交 urls 字符串数组。
 */
public record RuleGroupSourcesRequest(String group, List<RuleSourceItem> sources,
                                      List<String> urls, Integer intervalSeconds,
                                      Boolean enabled) {

    public RuleGroupSourcesRequest(String group, List<String> urls,
                                   Integer intervalSeconds, Boolean enabled) {
        this(group, null, urls, intervalSeconds, enabled);
    }

    public List<RuleSourceItem> normalizedSources() {
        if (sources != null && !sources.isEmpty()) {
            return List.copyOf(sources);
        }
        List<RuleSourceItem> items = new ArrayList<>();
        if (urls != null) {
            for (String url : urls) {
                if (url != null && !url.isBlank()) {
                    items.add(new RuleSourceItem(null, url.trim()));
                }
            }
        }
        return List.copyOf(items);
    }

    public int normalizedIntervalSeconds() {
        if (intervalSeconds == null) {
            return 3600;
        }
        return intervalSeconds <= 0 ? 3600 : Math.max(60, intervalSeconds);
    }

    public boolean normalizedEnabled() {
        if (enabled != null) {
            return enabled;
        }
        return intervalSeconds == null || intervalSeconds > 0;
    }
}