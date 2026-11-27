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

package com.example.dns.web.rulesource;

import com.example.dns.api.RecordType;
import com.example.dns.filter.index.CompiledRules;
import com.example.dns.filter.rule.FilterRule;
import com.example.dns.filter.rule.RuleKind;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TXT 流式解析边界测试（雷区 5）+ 通配符与 filter-engine 对齐（雷区 3）+
 * 来源标识传播（验收 3）。
 */
class TxtRuleParserTest {

    @TempDir
    Path tempDir;

    private Path write(String content) throws IOException {
        Path file = tempDir.resolve("list.txt");
        Files.writeString(file, content, StandardCharsets.UTF_8);
        return file;
    }

    @Test
    void parsesCommentsHostsAndBareDomains() throws Exception {
        Path file = write("""
                # 整行注释
                ! adblock 风格注释
                0.0.0.0 ads.example
                bare.example

                """);
        List<FilterRule> rules = TxtRuleParser.parseFile(file, "custom:t1");
        assertEquals(2, rules.size());
        assertEquals("ads.example", rules.get(0).pattern());
        assertEquals(RuleKind.SUBDOMAIN, rules.get(0).kind());
        assertEquals("bare.example", rules.get(1).pattern());
    }

    @Test
    void skipsHostsInlineComment() throws Exception {
        Path file = write("0.0.0.0 ads.example # inline comment\n");
        List<FilterRule> rules = TxtRuleParser.parseFile(file, "custom:t1");
        assertEquals(1, rules.size());
        assertEquals("ads.example", rules.get(0).pattern());
    }

    @Test
    void skipsSemicolonComments() throws Exception {
        // DNS 列表惯例（Spamhaus 等）：整行 ; 注释与行内 ; 备注，备注词不得被误当域名
        Path file = write("""
                ; 整行分号注释
                0.0.0.0 ads.example ; SBL123
                blocked.example;nonSpaceStay
                """);
        List<FilterRule> rules = TxtRuleParser.parseFile(file, "custom:t1");
        assertEquals(1, rules.size());
        assertEquals("ads.example", rules.get(0).pattern(),
                "行内 ; 备注应被截断，仅保留域名");
        // 前置非空白的 ; 不作注释符（保持 ||domain/path;p 之类 URL 锚定行兼容），
        // x;y 紧贴形态交由 RuleParser 按非法域名丢弃
    }

    @Test
    void wildcardAlignsWithFilterEngine() throws Exception {
        // 雷区 3：*.example.com 必须与 filter-engine 完全兼容——
        // TXT 解析出 WILDCARD，编译进后缀树后匹配真子域、不匹配裸域
        Path file = write("*.wild.example\n");
        List<FilterRule> rules = TxtRuleParser.parseFile(file, "official:adblock-basic");
        assertEquals(1, rules.size());
        assertEquals(RuleKind.WILDCARD, rules.get(0).kind());
        assertEquals("wild.example", rules.get(0).pattern());

        CompiledRules compiled = CompiledRules.compile(rules);
        assertNotNull(compiled.find("sub.wild.example", RecordType.A, "*", false),
                "通配规则应命中真子域");
        assertNotNull(compiled.find("a.b.wild.example", RecordType.A, "*", false),
                "通配规则应命中多级子域");
        assertNull(compiled.find("wild.example", RecordType.A, "*", false),
                "通配规则不得命中裸域本身");
    }

    @Test
    void propagatesSourceTagForIdentification() throws Exception {
        Path file = write("tagged.example\n");
        List<FilterRule> official = TxtRuleParser.parseFile(file, "official:sec-pro");
        List<FilterRule> custom = TxtRuleParser.parseFile(file, "custom:abc123");
        assertEquals("official:sec-pro", official.get(0).source());
        assertEquals("custom:abc123", custom.get(0).source());
    }

    @Test
    void deduplicatesAndDropsInvalidDomains() throws Exception {
        Path file = write("""
                dup.example
                dup.example
                invalid_domain..com
                bad!domain.example
                """ + "x".repeat(64) + ".example\n");
        List<FilterRule> rules = TxtRuleParser.parseFile(file, "custom:t1");
        assertEquals(1, rules.size(), "重复与非法域名均应被过滤，仅剩 dup.example");
        assertEquals("dup.example", rules.get(0).pattern());
    }

    @Test
    void handlesCrlfLineEndings() throws Exception {
        Path file = write("d1.example\r\nd2.example\r\n");
        List<FilterRule> rules = TxtRuleParser.parseFile(file, "custom:t1");
        assertEquals(2, rules.size());
        assertEquals("d1.example", rules.get(0).pattern());
        assertEquals("d2.example", rules.get(1).pattern());
    }

    @Test
    void dropsOverlongHostsLineAtCharLimit() throws Exception {
        // 防注入：整行超过 MAX_LINE_CHARS 的 hosts 行被丢弃（不会拆出任何规则）
        String domains = "0.0.0.0 " + "a.co ".repeat(900); // 远超 4096 字符
        assertTrue(domains.length() > TxtRuleParser.MAX_LINE_CHARS);
        Path file = write(domains + "\nshort.example\n");
        List<FilterRule> rules = TxtRuleParser.parseFile(file, "custom:t1");
        assertEquals(1, rules.size(), "超长行整体丢弃，短行正常解析");
        assertEquals("short.example", rules.get(0).pattern());
    }

    @Test
    void keepsLineExactlyAtCharLimit() throws Exception {
        // 边界：恰好 MAX_LINE_CHARS 的行不因长度被丢弃（仅按域名合法性过滤）
        String base = "0.0.0.0 a.co";
        int pad = TxtRuleParser.MAX_LINE_CHARS - base.length();
        String exact = base + " #".substring(0, 2) + "z".repeat(Math.max(0, pad - 2));
        assertEquals(TxtRuleParser.MAX_LINE_CHARS, exact.length());
        Path file = write(exact + "\n");
        List<FilterRule> rules = TxtRuleParser.parseFile(file, "custom:t1");
        assertEquals(1, rules.size(), "恰好达限的行应保留");
        assertEquals("a.co", rules.get(0).pattern());
    }

    @Test
    void parsesAdblockAnchorAsSubdomainRule() throws Exception {
        Path file = write("||tracker.example^\n");
        List<FilterRule> rules = TxtRuleParser.parseFile(file, "custom:t1");
        assertEquals(1, rules.size());
        assertEquals("tracker.example", rules.get(0).pattern());
        assertEquals(RuleKind.SUBDOMAIN, rules.get(0).kind());
    }
}