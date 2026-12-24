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
import com.example.dns.filter.rule.RuleKind;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleParserTest {

    @Test
    void 解析注释与空行() {
        assertTrue(RuleParser.parse("", "t", 1).isEmpty());
        assertTrue(RuleParser.parse("! comment", "t", 1).isEmpty());
        assertTrue(RuleParser.parse("# comment", "t", 1).isEmpty());
        assertTrue(RuleParser.parse("   ", "t", 1).isEmpty());
    }

    @Test
    void 解析hosts屏蔽行() {
        List<FilterRule> rules = RuleParser.parse("0.0.0.0 ads.example.com tracker.example.com", "hosts", 1);
        assertEquals(2, rules.size());
        assertEquals("ads.example.com", rules.get(0).pattern());
        assertEquals(RuleKind.SUBDOMAIN, rules.get(0).kind());
        assertNull(rules.get(0).rewriteTarget());
        assertEquals("tracker.example.com", rules.get(1).pattern());
    }

    @Test
    void 解析hosts重写行() {
        List<FilterRule> rules = RuleParser.parse("1.2.3.4 api.example.com", "hosts", 2);
        assertEquals(1, rules.size());
        assertEquals("1.2.3.4", rules.get(0).rewriteTarget());
    }

    @Test
    void 解析hostsIPv6重写行() {
        List<FilterRule> rules = RuleParser.parse("2001:db8::1 api.example.com", "hosts", 3);
        assertEquals(1, rules.size());
        assertEquals("2001:db8::1", rules.get(0).rewriteTarget());
    }

    @Test
    void 解析纯域名与通配符() {
        List<FilterRule> plain = RuleParser.parse("example.com", "list", 1);
        assertEquals(RuleKind.SUBDOMAIN, plain.get(0).kind());
        assertEquals("example.com", plain.get(0).pattern());

        List<FilterRule> wildcard = RuleParser.parse("*.example.com", "list", 2);
        assertEquals(RuleKind.WILDCARD, wildcard.get(0).kind());
        assertEquals("example.com", wildcard.get(0).pattern());
    }

    @Test
    void 解析通配符重写行() {
        List<FilterRule> rules = RuleParser.parseList(
                "*.ex.com web.ex1.com\n*.EX.COM. WEB.EX.COM", "rewrite");
        assertEquals(1, rules.size());
        assertEquals(RuleKind.WILDCARD, rules.get(0).kind());
        assertEquals("*.ex.com", rules.get(0).pattern());
        assertEquals("web.ex1.com", rules.get(0).rewriteTarget());
    }

    @Test
    void 解析正则规则() {
        List<FilterRule> rules = RuleParser.parse("/ads?[0-9]+\\.example\\.com/", "list", 1);
        assertEquals(1, rules.size());
        assertEquals(RuleKind.REGEX, rules.get(0).kind());
        assertEquals("ads?[0-9]+\\.example\\.com", rules.get(0).pattern());
    }

    @Test
    void 解析Adblock域名规则() {
        List<FilterRule> rules = RuleParser.parse("||example.com^", "adblock", 1);
        assertEquals(1, rules.size());
        assertEquals(RuleKind.SUBDOMAIN, rules.get(0).kind());
        assertEquals("example.com", rules.get(0).pattern());
        assertFalse(rules.get(0).exception());
    }

    @Test
    void 解析Adblock例外规则() {
        List<FilterRule> rules = RuleParser.parse("@@||example.com^", "adblock", 2);
        assertEquals(1, rules.size());
        assertTrue(rules.get(0).exception());
        assertEquals("example.com", rules.get(0).pattern());
    }

    @Test
    void 解析Important修饰符() {
        List<FilterRule> rules = RuleParser.parse("||example.com^$important", "adblock", 3);
        assertTrue(rules.get(0).important());
        assertEquals("example.com", rules.get(0).pattern());
    }

    @Test
    void 解析Client与Dnstype修饰符() {
        List<FilterRule> rules =
                RuleParser.parse("||example.com^$client=192.168.1.0/24,dnstype=A|AAAA", "adblock", 4);
        FilterRule rule = rules.get(0);
        assertNotNull(rule.clientMatcher());
        assertTrue(rule.clientMatcher().matches("192.168.1.50"));
        assertFalse(rule.clientMatcher().matches("10.0.0.1"));
        assertTrue(rule.appliesToDnsType("A"));
        assertTrue(rule.appliesToDnsType("AAAA"));
        assertFalse(rule.appliesToDnsType("TXT"));
    }

    @Test
    void 解析URL锚定规则() {
        List<FilterRule> rules = RuleParser.parse("|http://ads.example.com/banner^|", "adblock", 5);
        assertEquals(1, rules.size());
        assertEquals("ads.example.com", rules.get(0).pattern());
    }

    @Test
    void 多行列表解析() {
        List<FilterRule> rules = RuleParser.parseList(
                "! 头部注释\n||a.com^\n\n||b.com^\n0.0.0.0 c.com\n", "multi");
        assertEquals(3, rules.size());
        assertEquals("a.com", rules.get(0).pattern());
        assertEquals("b.com", rules.get(1).pattern());
        assertEquals("c.com", rules.get(2).pattern());
        assertEquals(4, rules.get(1).lineNumber());
    }

    @Test
    void 未知修饰符被忽略() {
        List<FilterRule> rules = RuleParser.parse("||example.com^$dnsrewrite,nooptout", "adblock", 6);
        assertEquals(1, rules.size());
        assertFalse(rules.get(0).important());
    }

    @Test
    void 非法域名被拒绝() {
        assertTrue(RuleParser.parse("||bad..com^", "adblock", 7).isEmpty());
        assertTrue(RuleParser.parse("||^", "adblock", 8).isEmpty());
    }
}