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

/**
 * 正则安全闸门：只允许线性/低风险的规则正则，拒绝可能引发灾难性回溯的写法。
 *
 * <p>拦截项：反向引用、前后向断言、命名组/条件组、嵌套无限量词（如 {@code (a+)+}）、
 * 量词作用于含交替分支的组（如 {@code (a|aa)+}）、超大重复次数与超长表达式。
 * 规则匹配的输入是域名（≤253 字符），但仍需在加载阶段拒绝恶意表达式，避免 CPU 打满。</p>
 */
public final class RegexSafety {

    public static final int MAX_PATTERN_LENGTH = 512;
    private static final int MAX_GROUP_COUNT = 32;
    private static final int MAX_ALTERNATIONS = 64;
    private static final int MAX_REPEAT = 1000;
    private static final int MAX_WILDCARD_DOTS = 8;

    private RegexSafety() {
    }

    public static boolean isSafe(String pattern) {
        if (pattern == null || pattern.isBlank() || pattern.length() > MAX_PATTERN_LENGTH) {
            return false;
        }
        if (hasForbiddenConstruct(pattern)) {
            return false;
        }
        return scan(pattern);
    }

    /** 反向引用、前后向断言、命名/条件组、原子组等一律拒绝（规则场景不需要）。 */
    private static boolean hasForbiddenConstruct(String pattern) {
        if (pattern.contains(".*.*")) {
            return true;
        }
        for (int i = 0; i < pattern.length(); i++) {
            char c = pattern.charAt(i);
            if (c == '\\') {
                if (i + 1 >= pattern.length()) {
                    return true;
                }
                char next = pattern.charAt(i + 1);
                if (Character.isDigit(next) || next == 'k') {
                    return true;
                }
                i++;
                continue;
            }
            if (c == '(' && i + 1 < pattern.length() && pattern.charAt(i + 1) == '?') {
                if (!isAllowedGroupPrefix(pattern, i + 2)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isAllowedGroupPrefix(String pattern, int from) {
        if (from >= pattern.length()) {
            return false;
        }
        char c = pattern.charAt(from);
        if (c == ':') {
            return true;
        }
        // 允许内联标志 (?i) / (?im) / (?i:...)，但不允许断言、命名组、条件组、原子组
        int i = from;
        while (i < pattern.length()) {
            char flag = pattern.charAt(i);
            if (flag == ')' || flag == ':') {
                return i > from;
            }
            if ("imsuxd-".indexOf(flag) < 0) {
                return false;
            }
            i++;
        }
        return false;
    }

    private static boolean scan(String pattern) {
        GroupState root = new GroupState();
        GroupState current = root;
        java.util.ArrayDeque<GroupState> stack = new java.util.ArrayDeque<>();
        int groupCount = 0;
        int alternations = 0;
        int wildcardDots = 0;
        boolean previousDotStar = false;

        for (int i = 0; i < pattern.length(); i++) {
            char c = pattern.charAt(i);
            if (c == '\\') {
                i++;
                previousDotStar = false;
                continue;
            }
            if (c == '[') {
                i = skipCharacterClass(pattern, i);
                previousDotStar = false;
                continue;
            }
            switch (c) {
                case '(' -> {
                    if (++groupCount > MAX_GROUP_COUNT) {
                        return false;
                    }
                    stack.push(current);
                    current = new GroupState();
                }
                case ')' -> {
                    GroupState closed = current;
                    current = stack.isEmpty() ? root : stack.pop();
                    Quantifier quantifier = readQuantifier(pattern, i + 1);
                    if (quantifier != null) {
                        if (!quantifier.bounded()) {
                            if (closed.unbounded || closed.alternation) {
                                return false;
                            }
                            current.unbounded = true;
                        }
                        i = quantifier.endIndex() - 1;
                    }
                }
                case '|' -> {
                    if (++alternations > MAX_ALTERNATIONS) {
                        return false;
                    }
                    if (!stack.isEmpty()) {
                        current.alternation = true;
                    }
                    previousDotStar = false;
                }
                case '*' , '+' -> {
                    current.unbounded = true;
                    previousDotStar = false;
                }
                case '{' -> {
                    Quantifier quantifier = readQuantifier(pattern, i);
                    if (quantifier == null) {
                        previousDotStar = false;
                        continue;
                    }
                    if (!quantifier.bounded()) {
                        current.unbounded = true;
                    }
                    if (quantifier.max() > MAX_REPEAT) {
                        return false;
                    }
                    i = quantifier.endIndex() - 1;
                    previousDotStar = false;
                }
                case '.' -> {
                    boolean dotStar = i + 1 < pattern.length()
                            && pattern.charAt(i + 1) == '*'
                            && (i == 0 || pattern.charAt(i - 1) != '\\');
                    if (dotStar) {
                        wildcardDots++;
                        if (wildcardDots > MAX_WILDCARD_DOTS || previousDotStar) {
                            return false;
                        }
                        previousDotStar = true;
                    } else {
                        previousDotStar = false;
                    }
                }
                default -> previousDotStar = false;
            }
        }
        return stack.isEmpty();
    }

    private static int skipCharacterClass(String pattern, int openIndex) {
        for (int i = openIndex + 1; i < pattern.length(); i++) {
            char c = pattern.charAt(i);
            if (c == '\\') {
                i++;
            } else if (c == ']') {
                return i;
            }
        }
        return pattern.length() - 1;
    }

    /** 读取位置 index 开始的量词；不是量词返回 null。 */
    private static Quantifier readQuantifier(String pattern, int index) {
        if (index >= pattern.length()) {
            return null;
        }
        char c = pattern.charAt(index);
        if (c == '?') {
            return new Quantifier(index + 1, 1, true);
        }
        if (c == '*' || c == '+') {
            return new Quantifier(index + 1, 0, false);
        }
        if (c != '{') {
            return null;
        }
        int close = pattern.indexOf('}', index + 1);
        if (close < 0) {
            return null;
        }
        String body = pattern.substring(index + 1, close).trim();
        if (body.isEmpty()) {
            return null;
        }
        try {
            int comma = body.indexOf(',');
            if (comma < 0) {
                int exact = Integer.parseInt(body);
                return new Quantifier(close + 1, exact, true);
            }
            int min = body.substring(0, comma).isBlank()
                    ? 0 : Integer.parseInt(body.substring(0, comma).trim());
            String maxText = body.substring(comma + 1).trim();
            if (maxText.isEmpty()) {
                return new Quantifier(close + 1, min, false);
            }
            int max = Integer.parseInt(maxText);
            return new Quantifier(close + 1, max, true);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private record Quantifier(int endIndex, int max, boolean bounded) {
    }

    private static final class GroupState {
        private boolean unbounded;
        private boolean alternation;
    }
}