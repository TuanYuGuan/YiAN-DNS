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
import com.example.dns.filter.rule.FilterRuleGroup;
import com.example.dns.filter.rule.RewriteCycleDetector;
import com.example.dns.filter.rule.RuleGroupType;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RewriteValidatorTest {

    @Test
    void 识别IPv4与IPv6目标() {
        assertEquals(RewriteValidator.TargetKind.IPV4,
                RewriteValidator.parseTarget("a.example.com", "10.0.0.1").kind());
        assertEquals(RewriteValidator.TargetKind.IPV6,
                RewriteValidator.parseTarget("a.example.com", "2001:db8::1").kind());
    }

    @Test
    void CNAME必须是三级以上子域名且不能指向自身() {
        RewriteValidator.Target target = RewriteValidator.parseTarget(
                "a.example.com", "origin.example.net");
        assertEquals("origin.example.net", target.value());
        assertThrows(IllegalArgumentException.class,
                () -> RewriteValidator.parseTarget("a.example.com", "example.com"));
        assertThrows(IllegalArgumentException.class,
                () -> RewriteValidator.parseTarget("a.example.com", "a.example.com"));
        assertThrows(IllegalArgumentException.class,
                () -> RewriteValidator.parseTarget("a.example.com", "*.example.net"));
    }

    @Test
    void 通配符源域名被拒绝() {
        assertThrows(IllegalArgumentException.class,
                () -> RewriteValidator.validateSource("*.example.com"));
        assertEquals("a.example.com", RewriteValidator.validateSource("A.Example.COM."));
    }

    @Test
    void 间接CNAME环路被整体丢弃() {
        List<FilterRule> rules = RuleParser.parseList(
                "a.example.com b.example.com\nb.example.com c.example.com\nc.example.com a.example.com",
                "loop");
        RewriteCycleDetector.SanitizeResult result = RewriteCycleDetector.sanitize(rules);
        assertEquals(0, result.rules().size());
        assertEquals(3, result.warnings().size());
        assertTrue(result.warnings().stream().allMatch(w -> w.contains("环路")));
    }

    @Test
    void 非环路链保留() {
        List<FilterRule> rules = RuleParser.parseList(
                "a.example.com b.example.com\nb.example.com origin.example.net", "chain");
        RewriteCycleDetector.SanitizeResult result = RewriteCycleDetector.sanitize(rules);
        assertEquals(2, result.rules().size());
        assertTrue(result.warnings().isEmpty());
    }

    @Test
    void 重写组构建时应用严格校验() {
List<FilterRule> input = RuleParser.parseList("""
                        a.example.com 1.2.3.4
                        b.example.com origin.example.net
                        x.example.com y.example.net
                        y.example.net x.example.com
                        """, "rewrite");
        FilterRuleGroup group = FilterRuleGroup.builder("rewrite")
                .type(RuleGroupType.REWRITE)
                .addRules(input)
                .build();
        assertEquals(2, group.ruleCount(), "count=" + group.ruleCount()
                + " warnings=" + group.warnings());
        assertTrue(group.warnings().stream().anyMatch(w -> w.contains("环路")));
    }
}