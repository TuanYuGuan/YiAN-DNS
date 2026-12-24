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

import com.example.dns.filter.rule.FilterRule;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Locale;
import java.util.Objects;

/**
 * 重写规则校验：源域名必须是精确域名或单级 {@code *.基域} 通配；目标只能是 IPv4、IPv6 或合法子域名 CNAME。
 * CNAME 目标至少三级标签（禁止指向根域/TLD），不得与源域名相同；
 * 通配源还禁止指向其基域或其子域（同域自指/循环），允许跨域目标。
 */
public final class RewriteValidator {

    public static final String WILDCARD_PREFIX = "*.";

    public enum TargetKind {
        IPV4,
        IPV6,
        CNAME
    }

    public record Target(TargetKind kind, String value) {
        public Target {
            Objects.requireNonNull(kind, "kind");
            Objects.requireNonNull(value, "value");
        }
    }

    private RewriteValidator() {
    }

    /**
     * 校验并归一化重写目标；非法时抛出 IllegalArgumentException（消息可直接返回 API）。
     * 对通配源，先剥离 {@code *.} 得到基域，再拒绝落在基域或其子域下的 CNAME 目标。
     */
    public static Target parseTarget(String sourceDomain, String rawTarget) {
        String source = normalizeDomain(sourceDomain);
        String target = rawTarget == null ? "" : rawTarget.trim();
        if (target.isEmpty()) {
            throw new IllegalArgumentException("重写目标不能为空");
        }
        if (target.startsWith("[") && target.endsWith("]")) {
            target = target.substring(1, target.length() - 1);
        }
        if (isIpv4Literal(target)) {
            return new Target(TargetKind.IPV4, target);
        }
        if (target.indexOf(':') >= 0) {
            if (!isIpv6Literal(target)) {
                throw new IllegalArgumentException("非法的 IPv6 地址: " + target);
            }
            return new Target(TargetKind.IPV6, target.toLowerCase(Locale.ROOT));
        }
        if (target.indexOf('*') >= 0) {
            throw new IllegalArgumentException("CNAME 目标禁止使用通配符: " + target);
        }
        String cname = normalizeDomain(target);
        if (!isValidHostname(cname)) {
            throw new IllegalArgumentException("非法的 CNAME 目标域名: " + target);
        }
        if (countLabels(cname) < 3) {
            throw new IllegalArgumentException(
                    "CNAME 目标必须是子域名（至少三级标签），禁止根域名/TLD: " + target);
        }
        if (cname.equals(source)) {
            throw new IllegalArgumentException("CNAME 目标不能指向源域名自身: " + target);
        }
        String wildBase = wildcardBase(source);
        if (wildBase != null && (cname.equals(wildBase) || cname.endsWith("." + wildBase))) {
            throw new IllegalArgumentException("通配符源的目标不能指向同域或其子域名: " + target);
        }
        return new Target(TargetKind.CNAME, cname);
    }

    /**
     * 重写源必须是精确域名（至少两级标签）或单级 {@code *.基域}（基域至少两级标签），禁止 IP 与正则。
     *
     * @return 规范化后的源：{@code *.ex.com} 或 {@code ex.com}，保持通配前缀供 {@link #parseTarget} 判定同域。
     */
    public static String validateSource(String rawSource) {
        String source = normalizeDomain(rawSource);
        if (source.isEmpty()) {
            throw new IllegalArgumentException("重写源域名不能为空");
        }
        if (source.startsWith(WILDCARD_PREFIX)) {
            if (wildcardBase(source) == null) {
                throw new IllegalArgumentException(
                        "通配符源仅支持单级 *. 形式且基域至少两级（如 *.ex.com）: " + rawSource);
            }
            return source;
        }
        if (source.indexOf('*') >= 0) {
            throw new IllegalArgumentException("重写源域名禁止使用通配符: " + rawSource);
        }
        if (!isValidHostname(source)) {
            throw new IllegalArgumentException("非法的重写源域名: " + rawSource);
        }
        if (countLabels(source) < 2) {
            throw new IllegalArgumentException("重写源域名至少需要两级标签: " + rawSource);
        }
        return source;
    }

    /** 将已解析规则严格校验并归一化，返回带规范目标的新规则。 */
    public static FilterRule validateRule(FilterRule rule) {
        if (rule.kind() == com.example.dns.filter.rule.RuleKind.REGEX
                || rule.rewriteTarget() == null || rule.rewriteTarget().isBlank()) {
            throw new IllegalArgumentException("重写组只能包含“源域名 目标”一对一规则: "
                    + rule.raw());
        }
        if (rule.kind() != com.example.dns.filter.rule.RuleKind.EXACT
                && rule.kind() != com.example.dns.filter.rule.RuleKind.WILDCARD) {
            throw new IllegalArgumentException("重写源必须是精确域名或 *. 通配域名，禁止后缀/正则匹配: "
                    + rule.raw());
        }
        String source = validateSource(rule.pattern());
        Target target = parseTarget(source, rule.rewriteTarget());
        com.example.dns.filter.rule.RuleKind kind = wildcardBase(source) == null
                ? com.example.dns.filter.rule.RuleKind.EXACT
                : com.example.dns.filter.rule.RuleKind.WILDCARD;
        return new FilterRule(kind, source, rule.raw(), rule.exception(),
                rule.important(), rule.clientMatcher(), rule.dnsTypes(), target.value(),
                rule.source(), rule.lineNumber());
    }

    /**
     * 对已 {@link #normalizeDomain} 归一化的源，返回单级通配基域；非通配或不合法时返回 {@code null}。
     */
    public static String wildcardBase(String normalizedSource) {
        if (normalizedSource == null || !normalizedSource.startsWith(WILDCARD_PREFIX)) {
            return null;
        }
        String base = normalizedSource.substring(WILDCARD_PREFIX.length());
        if (base.isEmpty() || base.indexOf('*') >= 0 || !isValidHostname(base)
                || countLabels(base) < 2) {
            return null;
        }
        return base;
    }

    public static TargetKind targetKind(FilterRule rule) {
        return parseTarget(rule.pattern(), rule.rewriteTarget()).kind();
    }

    public static boolean isIpLiteral(String value) {
        return isIpv4Literal(value) || (value != null && value.indexOf(':') >= 0
                && isIpv6Literal(value));
    }

    public static boolean isIpv4Literal(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        String[] parts = value.split("\\.", -1);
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

public static boolean isIpv6Literal(String value) {
        if (value == null || value.indexOf(':') < 0 || value.indexOf('%') >= 0) {
            return false;
        }
        try {
            return InetAddress.getByName(value) instanceof Inet6Address;
        } catch (Exception e) {
            return false;
        }
    }

    public static String normalizeDomain(String domain) {
        String d = domain == null ? "" : domain.trim().toLowerCase(Locale.ROOT);
        while (d.endsWith(".")) {
            d = d.substring(0, d.length() - 1);
        }
        return d;
    }

    /** 严格主机名：字母/数字/连字符，标签首尾非连字符；不使用下划线。 */
    public static boolean isValidHostname(String domain) {
        if (domain == null || domain.isEmpty() || domain.length() > 253) {
            return false;
        }
        String[] labels = domain.split("\\.", -1);
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63
                    || label.startsWith("-") || label.endsWith("-")) {
                return false;
            }
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
                if (!ok) {
                    return false;
                }
            }
        }
        return true;
    }

    private static int countLabels(String domain) {
        return domain.split("\\.", -1).length;
    }
}