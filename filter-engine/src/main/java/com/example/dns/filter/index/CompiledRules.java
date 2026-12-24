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

import com.example.dns.api.RecordType;
import com.example.dns.filter.parse.RegexSafety;
import com.example.dns.filter.parse.RewriteValidator;
import com.example.dns.filter.rule.FilterRule;
import com.example.dns.filter.rule.RuleKind;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * 组内编译索引：域名后缀树 + 正则表。
 * 域名匹配为主快路径，正则为兜底通道；全部结构构建后不可变，查询无锁。
 * 编译时按 {@link FilterRule#dedupKey()} 去重，并用 {@link RegexSafety} 拒绝高风险正则。
 */
public final class CompiledRules {

    record RegexEntry(Pattern compiled, FilterRule rule) {
    }

    private final DomainSuffixTree tree;
    private final List<RegexEntry> regexes;
    private final int size;

    private CompiledRules(DomainSuffixTree tree, List<RegexEntry> regexes, int size) {
        this.tree = tree;
        this.regexes = regexes;
        this.size = size;
    }

    public static CompiledRules compile(Collection<FilterRule> rules) {
        DomainSuffixTree tree = new DomainSuffixTree();
        List<RegexEntry> regexes = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        int size = 0;
        for (FilterRule rule : rules) {
            if (!seen.add(rule.dedupKey())) {
                continue;
            }
            if (rule.kind() == RuleKind.REGEX) {
                if (!RegexSafety.isSafe(rule.pattern())) {
                    continue;
                }
                try {
                    regexes.add(new RegexEntry(Pattern.compile(rule.pattern()), rule));
                    size++;
                } catch (PatternSyntaxException ignored) {
                    // 跳过非法正则
                }
            } else {
                String pattern = RewriteValidator.normalizeDomain(rule.pattern());
                String base = RewriteValidator.wildcardBase(pattern);
                tree.insert(base != null ? base : pattern, rule);
                size++;
            }
        }
        return new CompiledRules(tree, List.copyOf(regexes), size);
    }

    public FilterRule find(String qname, RecordType qtype, String clientAddress, boolean important) {
        FilterRule domainHit = tree.find(qname, important,
                rule -> rule.important() == important && applicable(rule, qtype, clientAddress));
        if (domainHit != null) {
            return domainHit;
        }
        for (RegexEntry entry : regexes) {
            FilterRule rule = entry.rule();
            if (rule.important() != important || !applicable(rule, qtype, clientAddress)) {
                continue;
            }
            if (entry.compiled().matcher(qname).find()) {
                return rule;
            }
        }
        return null;
    }

    public int size() {
        return size;
    }

    static boolean applicable(FilterRule rule, RecordType qtype, String clientAddress) {
        if (!rule.appliesToDnsType(qtype.name())) {
            return false;
        }
        return rule.appliesToClient(clientAddress);
    }
}