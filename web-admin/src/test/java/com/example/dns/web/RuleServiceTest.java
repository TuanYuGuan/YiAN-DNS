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

package com.example.dns.web;

import com.example.dns.filter.rule.FilterRule;
import com.example.dns.web.dto.RuleResponse;
import com.example.dns.web.dto.RuleSourceDto;
import com.example.dns.web.dto.RuleSourceItem;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleServiceTest {

    @TempDir
    Path tempDir;

    @Test
    void 多格式规则去重并持久化() throws Exception {
        try (RuleService service = new RuleService(tempDir.resolve("rules.tsv"))) {
            RuleResponse response = service.add(
                    "! comment\n0.0.0.0 ads.example.com\n||ads.example.com^\n"
                            + "127.0.0.1 tracker.example.com\nplain.example.net\n",
                    "blocklist");
            assertTrue(response.accepted());
            assertEquals(3, response.addedRules());
            assertEquals(3, service.blockRules().size());
        }
    }

    @Test
    void 重写规则严格校验与环路拒绝() throws Exception {
        try (RuleService service = new RuleService(tempDir.resolve("rules.tsv"))) {
            RuleResponse first = service.add(
                    "a.example.com 1.2.3.4\nb.example.com origin.example.net", "rewrite");
            assertTrue(first.accepted());
            assertEquals(2, service.rewriteRules().size());

            assertFalse(service.add("c.example.com example.com", "rewrite").accepted(),
                    "CNAME 目标为根域名应拒绝");
            assertFalse(service.add("a.example.com a.example.com", "rewrite").accepted(),
                    "CNAME 指向自身应拒绝");

            assertTrue(service.add("x.example.com y.example.net", "rewrite").accepted());
            assertFalse(service.add("y.example.net x.example.com", "rewrite").accepted(),
                    "新增规则形成环路应整体拒绝");
            assertEquals(3, service.rewriteRules().size(), "拒绝后原规则保持不变");
        }
    }

    @Test
    void 通配符重写允许跨域并拒绝同域自指() throws Exception {
        try (RuleService service = new RuleService(tempDir.resolve("rules.tsv"))) {
            RuleResponse ok = service.add("*.ex.com web.ex1.com", "rewrite");
            assertTrue(ok.accepted());
            assertEquals(1, service.rewriteRules().size());
            assertEquals("*.ex.com", service.rewriteRules().get(0).pattern());
            assertEquals(com.example.dns.filter.rule.RuleKind.WILDCARD,
                    service.rewriteRules().get(0).kind());
            assertEquals("web.ex1.com", service.rewriteRules().get(0).rewriteTarget());

            assertFalse(service.add("*.ex.com web.ex.com", "rewrite").accepted());
            assertFalse(service.add("*.EX.COM. A.B.EX.COM.", "rewrite").accepted());
            assertFalse(service.replace("*.ex.com web.ex.com", "rewrite").accepted());
            assertEquals(1, service.rewriteRules().size(), "拒绝后原规则保持不变");
        }
    }

    @Test
    void 远程规则源下载后进入快照并可移除() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/rules.txt", exchange -> {
            byte[] body = "0.0.0.0 remote.example.com\n".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try (RuleService service = new RuleService(tempDir.resolve("rules.tsv"))) {
            RuleSourceDto source = service.addSource(
                    "http://127.0.0.1:" + server.getAddress().getPort() + "/rules.txt",
                    "blocklist", 60, true);
            long deadline = System.currentTimeMillis() + 5_000;
            while (System.currentTimeMillis() < deadline
                    && service.snapshot().blockRules().isEmpty()) {
                Thread.sleep(50);
            }
            List<FilterRule> rules = service.snapshot().blockRules();
            assertTrue(rules.stream().anyMatch(rule -> "remote.example.com".equals(rule.pattern())),
                    "远程规则应加载进快照");
            Thread.sleep(100);
            assertEquals(1, service.sources().get(0).ruleCount());
            assertTrue(service.removeSource(source.id()));
            assertTrue(service.snapshot().blockRules().isEmpty(), "移除源后规则应消失");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void 自定义列表混合规则分别进入黑白与重写快照() throws Exception {
        try (RuleService service = new RuleService(tempDir.resolve("rules.tsv"))) {
            RuleResponse response = service.add("""
                    ||custom-block.example^
                    @@||custom-allow.example^
                    custom-rewrite.example 1.2.3.4
                    """, "custom");
            assertTrue(response.accepted());
            assertEquals(3, response.customRuleCount());

            assertTrue(service.snapshot().blockRules().stream()
                    .anyMatch(rule -> "custom-block.example".equals(rule.pattern())));
            assertTrue(service.snapshot().allowRules().stream()
                    .anyMatch(rule -> "custom-allow.example".equals(rule.pattern())));
            assertTrue(service.snapshot().rewriteRules().stream()
                    .anyMatch(rule -> "custom-rewrite.example".equals(rule.pattern())));
            assertEquals(3, service.localRuleCount("custom"));
            assertTrue(service.localText("custom").contains("@@"));

            service.replace("", "custom");
            assertEquals(0, service.localRuleCount("custom"));
        }
    }

    @Test
    void 列表级上游源可整体同步与关闭自动更新() throws Exception {
        try (RuleService service = new RuleService(tempDir.resolve("rules.tsv"))) {
            List<RuleSourceDto> sources = service.saveSources("blocklist",
                    List.of("http://127.0.0.1:1/a.txt", "http://127.0.0.1:1/b.txt"),
                    86400, true);
            assertEquals(2, sources.size());
            assertEquals(86400, sources.get(0).intervalSeconds());

            sources = service.saveSources("blocklist",
                    List.of("http://127.0.0.1:1/a.txt"), 3600, false);
            assertEquals(1, sources.size());
            assertEquals(3600, sources.get(0).intervalSeconds());
            assertFalse(sources.get(0).enabled());
            assertEquals("paused", sources.get(0).status());

            assertEquals(1, service.refreshGroup("blocklist"),
                    "自动更新关闭时仍允许手动更新");
            assertEquals(0, service.sourcesForGroup("custom").size());
        }
    }

    @Test
    void 上游列表名称参与持久化() throws Exception {
        Path rules = tempDir.resolve("named-rules.tsv");
        try (RuleService service = new RuleService(rules)) {
            List<RuleSourceDto> sources = service.saveSourceItems("blocklist",
                    List.of(new RuleSourceItem("广告拦截列表", "http://127.0.0.1:1/ads.txt")),
                    3600, false);
            assertEquals("广告拦截列表", sources.get(0).name());
        }
        try (RuleService reloaded = new RuleService(rules)) {
            List<RuleSourceDto> sources = reloaded.sourcesForGroup("blocklist");
            assertEquals(1, sources.size());
            assertEquals("广告拦截列表", sources.get(0).name());
            assertEquals("http://127.0.0.1:1/ads.txt", sources.get(0).url());
        }
    }
}