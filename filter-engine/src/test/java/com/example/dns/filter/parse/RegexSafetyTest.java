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

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RegexSafetyTest {

    @Test
    void 允许常见线性正则() {
        assertTrue(RegexSafety.isSafe("^ads?\\.[0-9]+\\.example\\.com$"));
        assertTrue(RegexSafety.isSafe("(?:ads|tracker)\\.example\\.com"));
        assertTrue(RegexSafety.isSafe(".*ads.*"));
    }

    @Test
    void 拒绝嵌套无限量词与交替回溯() {
        assertFalse(RegexSafety.isSafe("(a+)+$"));
        assertFalse(RegexSafety.isSafe("(a*)*"));
        assertFalse(RegexSafety.isSafe("(a|aa)+"));
        assertFalse(RegexSafety.isSafe(".*.*"));
    }

    @Test
    void 拒绝反向引用断言与超大重复() {
        assertFalse(RegexSafety.isSafe("(a)\\1"));
        assertFalse(RegexSafety.isSafe("(?=secret)ads"));
        assertFalse(RegexSafety.isSafe("ads(?<!x)"));
        assertFalse(RegexSafety.isSafe("a{100000}"));
    }

    @Test
    void 拒绝超长表达式() {
        assertFalse(RegexSafety.isSafe("a".repeat(RegexSafety.MAX_PATTERN_LENGTH + 1)));
    }
}