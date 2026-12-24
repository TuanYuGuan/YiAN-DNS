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

package com.example.dns.filter;

import com.example.dns.api.DnsRequest;
import com.example.dns.api.RecordType;
import com.example.dns.filter.parse.RuleParser;
import com.example.dns.filter.rule.FilterRule;
import com.example.dns.filter.rule.FilterRuleGroup;
import com.example.dns.filter.rule.RuleGroupType;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import static org.junit.jupiter.api.Assertions.assertTrue;

class UserAwareFilterEngineTest {

    private static DnsRequest request(String qname, RecordType type, String client) {
        return new DnsRequest("id-1", client, qname, type, true,
                System.currentTimeMillis(), new byte[0]);
    }

    private static FilterRuleGroup group(String id, RuleGroupType type, int priority, String... lines) {
        List<FilterRule> rules = RuleParser.parseList(String.join("\n", lines), id);
        return FilterRuleGroup.builder(id)
                .name(id)
                .type(type)
                .priority(priority)
                .addRules(rules)
                .build();
    }

    @Test
    void 黑名单命中返回NXDOMAIN动作() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0, "||ads.example.com^"))
                .build();
        FilterResult r = engine.evaluate(request("ads.example.com", RecordType.A, "192.168.1.5"));
        assertTrue(r.isBlocked());
        FilterResult.Blocked blocked = (FilterResult.Blocked) r;
        assertEquals(FilterActionType.BLOCK_NXDOMAIN, blocked.action().type());
        assertEquals("block", blocked.groupName());
    }

    @Test
    void 黑名单覆盖子域() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0, "example.com"))
                .build();
        assertTrue(engine.evaluate(request("sub.ads.example.com", RecordType.A, "*")).isBlocked());
        assertFalse(engine.evaluate(request("example.org", RecordType.A, "*")).isBlocked());
    }

    @Test
    void 白名单覆盖黑名单() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0, "example.com"))
                .addGroup(group("allow", RuleGroupType.ALLOWLIST, 10, "@@||safe.example.com^"))
                .build();
        FilterResult r = engine.evaluate(request("safe.example.com", RecordType.A, "*"));
        assertFalse(r.isBlocked());
        FilterResult.Allowed allowed = (FilterResult.Allowed) r;
        assertEquals("safe.example.com", allowed.matchedRule());
    }

    @Test
    void 通配符仅匹配子域不含根域() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0, "*.example.com"))
                .build();
        assertTrue(engine.evaluate(request("www.example.com", RecordType.A, "*")).isBlocked());
        assertTrue(engine.evaluate(request("a.b.example.com", RecordType.A, "*")).isBlocked());
        assertFalse(engine.evaluate(request("example.com", RecordType.A, "*")).isBlocked());
    }

    @Test
    void 正则规则命中() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0, "/tracker[0-9]+\\.com/"))
                .build();
        assertTrue(engine.evaluate(request("tracker42.com", RecordType.A, "*")).isBlocked());
        assertTrue(engine.evaluate(request("x.tracker99.com", RecordType.A, "*")).isBlocked());
        assertFalse(engine.evaluate(request("tracker.com", RecordType.A, "*")).isBlocked());
    }

    @Test
    void 重写组拒绝无目标规则() {
        FilterRuleGroup rewrite = FilterRuleGroup.builder("rewrite")
                .type(RuleGroupType.REWRITE)
                .addRules(RuleParser.parseList("||plain.example.com^", "rewrite"))
                .build();
        assertEquals(0, rewrite.ruleCount());
        assertFalse(rewrite.warnings().isEmpty());

        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(rewrite)
                .build();
        assertFalse(engine.evaluate(request("plain.example.com", RecordType.A, "*")).isBlocked());
    }

    @Test
    void hosts行驱动重写IP() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("rewrite", RuleGroupType.REWRITE, 0,
                        "10.1.2.3 internal.example.com",
                        "2001:db8::9 v6.example.com"))
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0,
                        "0.0.0.0 blocked.example.com"))
                .build();

        FilterResult.Blocked a = assertInstanceOf(FilterResult.Blocked.class,
                engine.evaluate(request("internal.example.com", RecordType.A, "*")));
        assertEquals(FilterActionType.REWRITE_A, a.action().type());
        assertEquals("10.1.2.3", a.action().value());
        assertTrue(a.action().ttl() > 0);

        FilterResult.Blocked aaaa = assertInstanceOf(FilterResult.Blocked.class,
                engine.evaluate(request("v6.example.com", RecordType.AAAA, "*")));
        assertEquals(FilterActionType.REWRITE_AAAA, aaaa.action().type());
        assertEquals("2001:db8::9", aaaa.action().value());

        FilterResult.Blocked blocked = assertInstanceOf(FilterResult.Blocked.class,
                engine.evaluate(request("blocked.example.com", RecordType.A, "*")));
        assertEquals(FilterActionType.BLOCK_NXDOMAIN, blocked.action().type());
    }

    @Test
    void 重写优先于黑名单() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 50, "example.com"))
                .addGroup(group("rewrite", RuleGroupType.REWRITE, 0,
                        "1.2.3.4 special.example.com"))
                .build();
        FilterResult.Blocked r = assertInstanceOf(FilterResult.Blocked.class,
                engine.evaluate(request("special.example.com", RecordType.A, "*")));
        assertEquals(FilterActionType.REWRITE_A, r.action().type());
        assertEquals("1.2.3.4", r.action().value());
    }

    @Test
    void 重写自定义CNAME() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("rewrite", RuleGroupType.REWRITE, 0,
                        "cdn.example.com origin.example.net"))
                .build();
        FilterResult.Blocked r = assertInstanceOf(FilterResult.Blocked.class,
                engine.evaluate(request("cdn.example.com", RecordType.A, "*")));
        assertEquals(FilterActionType.CUSTOM_CNAME, r.action().type());
        assertEquals("origin.example.net", r.action().value());
    }

    @Test
    void important压过白名单() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0,
                        "||evil.example.com^$important"))
                .addGroup(group("allow", RuleGroupType.ALLOWLIST, 100,
                        "@@||evil.example.com^"))
                .build();
        assertTrue(engine.evaluate(request("evil.example.com", RecordType.A, "*")).isBlocked());
    }

    @Test
    void 组优先级决定胜负() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block-low", RuleGroupType.BLOCKLIST, 1, "example.com"))
                .addGroup(group("allow-high", RuleGroupType.ALLOWLIST, 99,
                        "@@||example.com^"))
                .build();
        FilterResult r = engine.evaluate(request("www.example.com", RecordType.A, "*"));
        assertFalse(r.isBlocked());
        assertEquals("allow-high", ((FilterResult.Allowed) r).groupName());
    }

    @Test
    void 不同用户使用不同名单() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("global-block", RuleGroupType.BLOCKLIST, 0, "||ads.com^"))
                .addClient("192.168.2.0/24",
                        group("kid-block", RuleGroupType.BLOCKLIST, 0, "||games.com^"),
                        group("kid-allow", RuleGroupType.ALLOWLIST, 10, "@@||ads.com^"))
                .build();

        assertTrue(engine.evaluate(request("games.com", RecordType.A, "192.168.2.8")).isBlocked());
        assertFalse(engine.evaluate(request("games.com", RecordType.A, "192.168.1.8")).isBlocked());

        assertFalse(engine.evaluate(request("ads.com", RecordType.A, "192.168.2.8")).isBlocked());
        assertTrue(engine.evaluate(request("ads.com", RecordType.A, "192.168.1.8")).isBlocked());
    }

    @Test
    void 规则内client修饰符限定生效范围() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0,
                        "||shop.example.com^$client=10.0.0.0/8"))
                .build();
        assertTrue(engine.evaluate(request("shop.example.com", RecordType.A, "10.1.2.3")).isBlocked());
        assertFalse(engine.evaluate(request("shop.example.com", RecordType.A, "192.168.1.1")).isBlocked());
    }

    @Test
    void dnstype修饰符限定记录类型() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0,
                        "||only-a.example.com^$dnstype=A"))
                .build();
        assertTrue(engine.evaluate(request("only-a.example.com", RecordType.A, "*")).isBlocked());
        assertFalse(engine.evaluate(request("only-a.example.com", RecordType.AAAA, "*")).isBlocked());
    }

    @Test
    void 旧接口返回兼容决策() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0, "||ads.com^"))
                .build();
        assertEquals(FilterDecision.BLOCK, engine.evaluate("ads.com"));
        assertEquals(FilterDecision.ALLOW, engine.evaluate("ok.com"));
    }

    @Test
    void 统计记录命中与未命中() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0, "||ads.com^"))
                .addGroup(group("allow", RuleGroupType.ALLOWLIST, 10, "@@||ok.ads.com^"))
                .addGroup(group("rw", RuleGroupType.REWRITE, 0, "9.9.9.9 dns.example.com"))
                .build();

        engine.evaluate(request("ads.com", RecordType.A, "*"));
        engine.evaluate(request("ok.ads.com", RecordType.A, "*"));
        engine.evaluate(request("dns.example.com", RecordType.A, "*"));
        engine.evaluate(request("clean.com", RecordType.A, "*"));

        FilterStats.Snapshot s = engine.stats();
        assertEquals(4, s.evaluations());
        assertEquals(2, s.allowed());
        assertEquals(1, s.blocked());
        assertEquals(1, s.rewritten());
        assertEquals(1L, s.perGroupHits().get("block"));
        assertEquals(1L, s.perGroupHits().get("allow"));
        assertEquals(1L, s.perGroupHits().get("rw"));
    }

    @Test
    void 最具体规则优先于宽泛规则() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0,
                        "example.com",
                        "||ads.example.com^"))
                .build();
        FilterResult.Blocked r = assertInstanceOf(FilterResult.Blocked.class,
                engine.evaluate(request("x.ads.example.com", RecordType.A, "*")));
        assertEquals("ads.example.com", r.matchedRule());
    }

    @Test
    void 并发评估一致性() throws Exception {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("block", RuleGroupType.BLOCKLIST, 0, "||ads.com^"))
                .build();
        int threads = 8;
        int perThread = 500;
        Thread[] workers = new Thread[threads];
        boolean[] failures = new boolean[threads];
        for (int t = 0; t < threads; t++) {
            int idx = t;
            workers[t] = new Thread(() -> {
                for (int i = 0; i < perThread; i++) {
                    if (!engine.evaluate(request("ads.com", RecordType.A, "*")).isBlocked()) {
                        failures[idx] = true;
                    }
                    if (engine.evaluate(request("clean.com", RecordType.A, "*")).isBlocked()) {
                        failures[idx] = true;
                    }
                }
            });
            workers[t].start();
        }
        for (Thread worker : workers) {
            worker.join();
        }
        for (boolean failure : failures) {
            assertFalse(failure);
        }
        assertEquals((long) threads * perThread * 2, engine.stats().evaluations());
    }

    @Test
    void 重复域名规则编译时去重() {
        FilterRuleGroup block = group("block", RuleGroupType.BLOCKLIST, 0,
                "||dup.example.com^", "||dup.example.com^", "dup.example.com");
        assertEquals(1, block.ruleCount());
    }

    @Test
    void 灾难性回溯正则被拒绝且不影响查询() {
        FilterRuleGroup block = group("block", RuleGroupType.BLOCKLIST, 0, "/(a+)+$/");
        assertEquals(0, block.ruleCount());
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder().addGroup(block).build();
        assertFalse(engine.evaluate(request("aaaaaaaaaaaaaaaa.example.com",
                RecordType.A, "*")).isBlocked());
    }

    @Test
    void 重写源域名严格一对一不匹配子域() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("rewrite", RuleGroupType.REWRITE, 0,
                        "a.example.com 1.2.3.4"))
                .build();
        assertTrue(engine.evaluate(request("a.example.com", RecordType.A, "*")).isBlocked());
        assertFalse(engine.evaluate(request("sub.a.example.com", RecordType.A, "*")).isBlocked());
    }

    @Test
    void 通配符重写匹配子域且不匹配基域() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("rewrite", RuleGroupType.REWRITE, 0,
                        "*.ex.com web.ex1.com"))
                .build();
        FilterResult.Blocked hit = assertInstanceOf(FilterResult.Blocked.class,
                engine.evaluate(request("a.ex.com", RecordType.A, "*")));
        assertEquals(FilterActionType.CUSTOM_CNAME, hit.action().type());
        assertEquals("web.ex1.com", hit.action().value());

        assertTrue(engine.evaluate(request("a.b.ex.com", RecordType.A, "*")).isBlocked());
        assertFalse(engine.evaluate(request("ex.com", RecordType.A, "*")).isBlocked());
        assertFalse(engine.evaluate(request("a.ex.com.cn", RecordType.A, "*")).isBlocked());
    }

    @Test
    void CNAME重写返回自定义CNAME动作() {
        UserAwareFilterEngine engine = UserAwareFilterEngine.builder()
                .addGroup(group("rewrite", RuleGroupType.REWRITE, 0,
                        "alias.example.com origin.example.net"))
                .build();
        FilterResult.Blocked blocked = assertInstanceOf(FilterResult.Blocked.class,
                engine.evaluate(request("alias.example.com", RecordType.A, "*")));
        assertEquals(FilterActionType.CUSTOM_CNAME, blocked.action().type());
        assertEquals("origin.example.net", blocked.action().value());
    }
}