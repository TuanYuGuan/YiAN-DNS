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

import com.example.dns.filter.parse.RewriteValidator;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 重写规则安全清洗：
 * <ol>
 *   <li>只保留“精确源域名或单级 *. 通配源 → IPv4/IPv6/CNAME”的一对一规则；</li>
 *   <li>CNAME 目标必须是合法子域名，不能指向自身，且通配源禁止同域自指；</li>
 *   <li>构建 CNAME 有向图，检测并丢弃所有形成环路（含多规则间接环）的规则。</li>
 * </ol>
 * 返回的规则集合与告警列表均为不可变对象，供引擎构建阶段使用。
 */
public final class RewriteCycleDetector {

    public record SanitizeResult(List<FilterRule> rules, List<String> warnings) {
        public SanitizeResult {
            rules = List.copyOf(rules);
            warnings = List.copyOf(warnings);
        }
    }

    private RewriteCycleDetector() {
    }

    public static SanitizeResult sanitize(Collection<FilterRule> input) {
        List<String> warnings = new ArrayList<>();
        Map<String, FilterRule> bySource = new LinkedHashMap<>();
        for (FilterRule rule : input) {
            FilterRule normalized;
            try {
                normalized = RewriteValidator.validateRule(rule);
            } catch (IllegalArgumentException e) {
                warnings.add("丢弃重写规则「" + rule.raw() + "」: " + e.getMessage());
                continue;
            }
            FilterRule previous = bySource.putIfAbsent(normalized.pattern(), normalized);
            if (previous != null) {
                warnings.add("丢弃重复重写规则「" + rule.raw() + "」: 源域名 "
                        + normalized.pattern() + " 已存在");
            }
        }

        Set<String> cyclic = findCyclicSources(bySource);

        List<FilterRule> safe = new ArrayList<>(bySource.size());
        for (Map.Entry<String, FilterRule> entry : bySource.entrySet()) {
            if (cyclic.contains(entry.getKey())) {
                warnings.add("丢弃重写规则「" + entry.getValue().raw()
                        + "」: CNAME 目标形成解析环路");
                continue;
            }
            safe.add(entry.getValue());
        }

        return new SanitizeResult(safe, warnings);
    }

    /** DFS 三色标记；返回所有处于环上的源域名。 */
    private static Set<String> findCyclicSources(Map<String, FilterRule> bySource) {
        Map<String, String> edges = new HashMap<>();
        for (Map.Entry<String, FilterRule> entry : bySource.entrySet()) {
            FilterRule rule = entry.getValue();
            if (RewriteValidator.targetKind(rule) == RewriteValidator.TargetKind.CNAME) {
                edges.put(entry.getKey(), rule.rewriteTarget());
            }
        }
        Set<String> cyclic = new LinkedHashSet<>();
        Set<String> visited = new HashSet<>();
        Set<String> visiting = new HashSet<>();
        List<String> path = new ArrayList<>();
        for (String source : edges.keySet()) {
            dfs(source, edges, visited, visiting, path, cyclic);
        }
        return cyclic;
    }

    private static void dfs(String node, Map<String, String> edges, Set<String> visited,
                            Set<String> visiting, List<String> path, Set<String> cyclic) {
        if (visited.contains(node)) {
            return;
        }
        if (visiting.contains(node)) {
            int start = path.indexOf(node);
            if (start >= 0) {
                cyclic.addAll(path.subList(start, path.size()));
            }
            return;
        }
        visiting.add(node);
        path.add(node);
        String target = edges.get(node);
        if (target != null && edges.containsKey(target)) {
            dfs(target, edges, visited, visiting, path, cyclic);
        }
        path.remove(path.size() - 1);
        visiting.remove(node);
        visited.add(node);
    }
}