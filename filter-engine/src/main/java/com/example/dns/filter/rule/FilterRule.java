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

import com.example.dns.filter.client.ClientMatcher;

import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * 单条过滤规则的不可变描述。
 * pattern 为规范化匹配模式：EXACT/SUBDOMAIN/WILDCARD 存域名，REGEX 存正则源码。
 */
public record FilterRule(
        RuleKind kind,
        String pattern,
        String raw,
        boolean exception,
        boolean important,
        ClientMatcher clientMatcher,
        Set<String> dnsTypes,
        String rewriteTarget,
        String source,
        int lineNumber
) {
    public FilterRule {
        Objects.requireNonNull(kind, "kind");
        Objects.requireNonNull(pattern, "pattern");
        Objects.requireNonNull(raw, "raw");
        if (dnsTypes != null) {
            dnsTypes = Set.copyOf(dnsTypes);
        }
    }

    public boolean appliesToDnsType(String qtypeName) {
        return dnsTypes == null || dnsTypes.contains(qtypeName);
    }

    public boolean appliesToClient(String clientAddress) {
        return clientMatcher == null || clientMatcher.matches(clientAddress);
    }

    public String describe() {
        return (source == null ? "-" : source) + ":" + lineNumber + " " + raw;
    }

    /** 内存去重键：归一化后的匹配语义，不含来源文件/行号。 */
    public String dedupKey() {
        String dns = dnsTypes == null ? "" : String.join(",", new java.util.TreeSet<>(dnsTypes));
        String client = clientMatcher == null ? "" : clientMatcher.spec();
        return kind.name() + "|" + pattern + "|" + exception + "|" + important
                + "|" + (rewriteTarget == null ? "" : rewriteTarget) + "|" + dns + "|" + client;
    }

    public static FilterRule domain(RuleKind kind, String pattern, String source, int lineNumber) {
        return new FilterRule(kind, pattern, pattern, false, false, null, null, null, source, lineNumber);
    }

    public static FilterRule of(RuleKind kind, String pattern, String raw, String source, int lineNumber) {
        return new FilterRule(kind, pattern, raw, false, false, null, null, null, source, lineNumber);
    }
}