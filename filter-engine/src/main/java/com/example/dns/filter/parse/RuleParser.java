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
import com.example.dns.filter.rule.FilterRule;
import com.example.dns.filter.rule.RuleKind;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * 统一规则解析器：hosts 行、纯域名、通配符 *.example.com、正则 /re/、
 * Adblock 风格（||domain^、@@ 例外、$important/$client/$dnstype）、URL 锚定。
 */
public final class RuleParser {

    private RuleParser() {
    }

    public static List<FilterRule> parseList(String content, String source) {
        List<FilterRule> out = new ArrayList<>();
        if (content == null || content.isEmpty()) {
            return out;
        }
        String normalized = content.replace("\r\n", "\n").replace('\r', '\n');
        String[] lines = normalized.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            out.addAll(parse(lines[i], source, i + 1));
        }
        return out;
    }

    public static List<FilterRule> parse(String line, String source, int lineNumber) {
        List<FilterRule> out = new ArrayList<>();
        if (line == null) {
            return out;
        }
        String trimmed = line.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("!") || trimmed.startsWith("#")) {
            return out;
        }

        boolean exception = false;
        String body = trimmed;
        if (body.startsWith("@@")) {
            exception = true;
            body = body.substring(2).trim();
            if (body.isEmpty()) {
                return out;
            }
        }

        if (body.length() > 2 && body.startsWith("/") && body.endsWith("/")) {
            addRegex(out, body, trimmed, exception, source, lineNumber);
            return out;
        }

        RuleModifiers.Parsed extracted = RuleModifiers.extract(body);
        RuleModifiers modifiers = extracted.modifiers();
        body = extracted.body().trim();
        if (body.isEmpty()) {
            return out;
        }

        if (isUrlAnchored(body)) {
            String host = extractHostFromUrl(body);
            if (host == null || host.isEmpty()) {
                return out;
            }
            addDomainRule(out, host, false, trimmed, exception, modifiers, null, source, lineNumber);
            return out;
        }

        if (body.startsWith("||")) {
            String rest = body.substring(2);
            String domain = cutDomain(rest);
            addDomainRule(out, domain, false, trimmed, exception, modifiers, null, source, lineNumber);
            return out;
        }

        String[] tokens = body.split("\\s+");
        if (tokens.length >= 2 && isIpLiteral(tokens[0])) {
            String ip = tokens[0];
            for (int i = 1; i < tokens.length; i++) {
                String host = stripHostComment(tokens[i]);
                if (host.isEmpty()) {
                    continue;
                }
                String target = isBlockHostsIp(ip) ? null : ip;
                addDomainRule(out, host, false, line.trim(), exception, modifiers, target,
                        source, lineNumber);
            }
            return out;
        }

        if (tokens.length == 2 && !isIpLiteral(tokens[0])) {
            String domainToken = stripHostComment(tokens[0]);
            String targetToken = stripHostComment(tokens[1]);
            String normalizedSource = normalizeDomain(domainToken);
            if (!targetToken.isEmpty() && (RewriteValidator.wildcardBase(normalizedSource) != null
                    || isValidDomain(normalizedSource))) {
                addDomainRule(out, domainToken, false, line.trim(), exception, modifiers,
                        targetToken, source, lineNumber);
                return out;
            }
        }

        if (body.startsWith("*.")) {
            String domain = cutDomain(body.substring(2));
            addDomainRule(out, domain, true, trimmed, exception, modifiers, null, source, lineNumber);
            return out;
        }

        if (body.indexOf('*') >= 0) {
            String regex = wildcardToRegex(body);
            addRegexPattern(out, regex, trimmed, exception, modifiers, source, lineNumber);
            return out;
        }

        addDomainRule(out, body, false, trimmed, exception, modifiers, null, source, lineNumber);
        return out;
    }

    private static void addRegex(List<FilterRule> out, String body, String raw,
                                 boolean exception, String source, int lineNumber) {
        String pattern = body.substring(1, body.length() - 1);
        if (pattern.isEmpty()) {
            return;
        }
        out.add(new FilterRule(RuleKind.REGEX, pattern, raw, exception, false,
                null, null, null, source, lineNumber));
    }

    private static void addRegexPattern(List<FilterRule> out, String pattern, String raw,
                                        boolean exception, RuleModifiers modifiers,
                                        String source, int lineNumber) {
        if (pattern.isEmpty()) {
            return;
        }
        out.add(new FilterRule(RuleKind.REGEX, pattern, raw, exception, modifiers.important(),
                firstClient(modifiers), modifiers.dnsTypes(), null, source, lineNumber));
    }

    private static void addDomainRule(List<FilterRule> out, String rawDomain, boolean wildcardOnly,
                                      String raw, boolean exception, RuleModifiers modifiers,
                                      String rewriteTarget, String source, int lineNumber) {
        String domain = normalizeDomain(rawDomain);
        if (RewriteValidator.wildcardBase(domain) == null && !isValidDomain(domain)) {
            return;
        }
        boolean rewrite = rewriteTarget != null && !rewriteTarget.isBlank();
        if (rewrite) {
            try {
                domain = RewriteValidator.validateSource(domain);
                rewriteTarget = RewriteValidator.parseTarget(domain, rewriteTarget).value();
            } catch (IllegalArgumentException e) {
                // 非法重写（通配源、根域 CNAME、非法 IP 等）在解析阶段直接丢弃
                return;
            }
        }
        RuleKind kind = rewrite
                ? (RewriteValidator.wildcardBase(domain) != null
                        ? RuleKind.WILDCARD : RuleKind.EXACT)
                : (wildcardOnly ? RuleKind.WILDCARD : RuleKind.SUBDOMAIN);
        out.add(new FilterRule(kind, domain, raw, exception, modifiers.important(),
                firstClient(modifiers), modifiers.dnsTypes(), rewriteTarget, source, lineNumber));
    }

    private static ClientMatcher firstClient(RuleModifiers modifiers) {
        List<ClientMatcher> clients = modifiers.clientMatchers();
        return clients.isEmpty() ? null : clients.get(0);
    }

    private static boolean isUrlAnchored(String body) {
        if (!body.startsWith("|")) {
            return false;
        }
        String lower = body.toLowerCase(Locale.ROOT);
        return lower.startsWith("|http://") || lower.startsWith("|https://");
    }

    static String extractHostFromUrl(String body) {
        String rest = body.substring(1);
        int scheme = rest.indexOf("://");
        if (scheme < 0) {
            return null;
        }
        String after = rest.substring(scheme + 3);
        int end = after.length();
        for (int i = 0; i < after.length(); i++) {
            char c = after.charAt(i);
            if (c == '/' || c == '^' || c == '|' || c == '*' || c == '?' || c == '$') {
                end = i;
                break;
            }
        }
        String hostPort = after.substring(0, end);
        int at = hostPort.lastIndexOf('@');
        if (at >= 0) {
            hostPort = hostPort.substring(at + 1);
        }
        int colon = hostPort.indexOf(':');
        if (colon >= 0) {
            hostPort = hostPort.substring(0, colon);
        }
        return hostPort;
    }

    static String cutDomain(String rest) {
        int end = rest.length();
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '^' || c == '/' || c == '|' || c == '$') {
                end = i;
                break;
            }
        }
        return rest.substring(0, end);
    }

    static String wildcardToRegex(String body) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (c == '*') {
                sb.append(".*");
            } else if ("\\.[]{}()+-?^$|".indexOf(c) >= 0) {
                sb.append('\\').append(c);
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    static boolean isIpLiteral(String token) {
        if (token.isEmpty()) {
            return false;
        }
        if (token.indexOf(':') >= 0) {
            return ClientMatcher.parseAddressBytes(token) != null
                    && token.indexOf('.') < 0;
        }
        String[] parts = token.split("\\.");
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
            }
            if (Integer.parseInt(part) > 255) {
                return false;
            }
        }
        return true;
    }

    private static boolean isBlockHostsIp(String ip) {
        return ip.equals("0.0.0.0") || ip.equals("::") || ip.equals("::0")
                || ip.startsWith("127.");
    }

    static String stripHostComment(String token) {
        int hash = token.indexOf('#');
        if (hash >= 0) {
            return token.substring(0, hash);
        }
        return token;
    }

    static String normalizeDomain(String domain) {
        String d = domain.toLowerCase(Locale.ROOT).trim();
        while (d.endsWith(".")) {
            d = d.substring(0, d.length() - 1);
        }
        return d;
    }

    static boolean isValidDomain(String domain) {
        if (domain.isEmpty() || domain.length() > 253) {
            return false;
        }
        String[] labels = domain.split("\\.", -1);
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63) {
                return false;
            }
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                        || c == '-' || c == '_';
                if (!ok) {
                    return false;
                }
            }
        }
        return true;
    }
}