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

package com.example.dns.filter.index;

import com.example.dns.filter.rule.FilterRule;
import com.example.dns.filter.rule.RuleKind;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Predicate;

/**
 * 倒排域名后缀树：标签从 TLD 向主机方向逐级索引。
 * 每个节点持有 normal / important 两个规则槽，查询自 TLD 向主机行走，
 * 保留最具体（最深）的适用规则。WILDCARD 仅匹配真子域，EXACT 仅匹配全等。
 */
final class DomainSuffixTree {

    private static final class Node {
        private final Map<String, Node> children = new HashMap<>();
        private FilterRule normal;
        private FilterRule important;
    }

    private final Node root = new Node();

    void insert(String domain, FilterRule rule) {
        String[] labels = domain.split("\\.");
        if (labels.length == 0 || domain.isEmpty()) {
            return;
        }
        Node cur = root;
        for (int i = labels.length - 1; i >= 0; i--) {
            String label = labels[i];
            if (label.isEmpty()) {
                return;
            }
            cur = cur.children.computeIfAbsent(label, k -> new Node());
        }
        if (rule.important()) {
            if (cur.important == null) {
                cur.important = rule;
            }
        } else {
            if (cur.normal == null) {
                cur.normal = rule;
            }
        }
    }

    FilterRule find(String qname, boolean important, Predicate<FilterRule> applicable) {
        if (qname == null || qname.isEmpty()) {
            return null;
        }
        String[] labels = qname.split("\\.");
        Node cur = root;
        FilterRule best = null;
        for (int i = labels.length - 1; i >= 0; i--) {
            String label = labels[i];
            if (label.isEmpty()) {
                break;
            }
            Node next = cur.children.get(label);
            if (next == null) {
                break;
            }
            cur = next;
            FilterRule candidate = important ? cur.important : cur.normal;
            if (candidate == null || !applicable.test(candidate)) {
                continue;
            }
            RuleKind kind = candidate.kind();
            if (kind == RuleKind.EXACT) {
                if (i == 0) {
                    return candidate;
                }
            } else if (kind == RuleKind.WILDCARD) {
                if (i > 0) {
                    best = candidate;
                }
            } else {
                best = candidate;
            }
        }
        return best;
    }
}