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

package com.example.dns.filter.parse;

import com.example.dns.filter.client.ClientMatcher;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Adblock 风格修饰符：$important、$client=、$dnstype=；未知修饰符忽略。
 */
public record RuleModifiers(boolean important, List<ClientMatcher> clientMatchers, Set<String> dnsTypes) {

    public static final RuleModifiers NONE = new RuleModifiers(false, List.of(), null);

    public RuleModifiers {
        clientMatchers = clientMatchers == null ? List.of() : List.copyOf(clientMatchers);
        dnsTypes = dnsTypes == null ? null : Set.copyOf(dnsTypes);
    }

    public static Parsed extract(String body) {
        int dollar = body.lastIndexOf('$');
        if (dollar <= 0) {
            return new Parsed(body, NONE);
        }
        String opts = body.substring(dollar + 1);
        String stripped = body.substring(0, dollar);
        if (opts.isEmpty()) {
            return new Parsed(stripped, NONE);
        }
        return new Parsed(stripped, parseOpts(opts));
    }

    private static RuleModifiers parseOpts(String opts) {
        boolean important = false;
        List<ClientMatcher> clients = new ArrayList<>();
        LinkedHashSet<String> dnsTypes = null;
        String[] parts = opts.split(",");
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i].trim();
            if (p.isEmpty()) {
                continue;
            }
            String lower = p.toLowerCase(Locale.ROOT);
            if (lower.equals("important")) {
                important = true;
            } else if (lower.startsWith("client=")) {
                clients.add(ClientMatcher.of(p.substring("client=".length())));
            } else if (lower.startsWith("dnstype=")) {
                if (dnsTypes == null) {
                    dnsTypes = new LinkedHashSet<>();
                }
                String value = p.substring("dnstype=".length());
                while (i + 1 < parts.length && parts[i + 1].indexOf('=') < 0
                        && !isKnownModifier(parts[i + 1])) {
                    value = value + "," + parts[++i];
                }
                for (String t : value.split("[,|]")) {
                    if (!t.isBlank()) {
                        dnsTypes.add(t.trim().toUpperCase(Locale.ROOT));
                    }
                }
            }
        }
        return new RuleModifiers(important, clients, dnsTypes);
    }

    private static boolean isKnownModifier(String token) {
        String lower = token.trim().toLowerCase(Locale.ROOT);
        return lower.equals("important") || lower.startsWith("client=")
                || lower.startsWith("dnstype=") || lower.startsWith("denyallow=")
                || lower.startsWith("badfilter") || lower.startsWith("dnsrewrite");
    }

    public record Parsed(String body, RuleModifiers modifiers) {
    }
}