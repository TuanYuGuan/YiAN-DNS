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

package com.example.dns.logging;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class QueryLogServiceTest {

    private static final long HOUR_MS = 3_600_000L;

    @TempDir
    Path tempDir;

    private static QueryLogEntry entry(long ts, String qname, String rcode,
                                       boolean blocked, boolean cached, String rule) {
        return new QueryLogEntry(ts, "192.168.1.10", qname, "A", rcode, blocked, cached, "223.5.5.5", 5, rule);
    }

    @Test
    void statisticsAggregateTotalBlockedCachedAndTopDomains() {
        try (QueryLogService service = QueryLogService.inMemory(1000)) {
            long now = System.currentTimeMillis();
            service.append(entry(now, "a.example.com", "NOERROR", false, false, ""));
            service.append(entry(now, "cdn.static.net", "NOERROR", false, true, ""));
            service.append(entry(now, "ads.tracker.net", "NXDOMAIN", true, false, "||ads.tracker.net^"));
            service.append(entry(now, "ads.tracker.net", "NXDOMAIN", true, false, "||ads.tracker.net^"));
            service.append(entry(now, "b.example.com", "NOERROR", false, false, ""));

            QueryLogStats stats = service.statistics(10);
            assertEquals(5, stats.total24h());
            assertEquals(2, stats.blocked24h());
            assertEquals(1, stats.cached24h());
            assertEquals(2, stats.nxdomain24h());
            assertEquals(5, stats.allTimeTotal());
            assertEquals(2, stats.allTimeBlocked());
            assertEquals(0.4, stats.blockRate24h(), 1e-9);
            assertEquals(4, stats.topDomains().size());
            assertEquals("ads.tracker.net", stats.topDomains().get(0).qname());
            assertEquals(2, stats.topDomains().get(0).count());
        }
    }

    @Test
    void statisticsExcludeEntriesOutside24hWindow() {
        try (QueryLogService service = QueryLogService.inMemory(1000)) {
            long now = System.currentTimeMillis();
            service.append(entry(now, "fresh.example.com", "NOERROR", false, false, ""));
            service.append(entry(now - 25 * HOUR_MS, "stale.example.com", "NOERROR", false, false, ""));

            QueryLogStats stats = service.statistics(10);
            assertEquals(1, stats.total24h());
            assertEquals(2, stats.allTimeTotal());
            assertEquals(1, stats.topDomains().size());
            assertEquals("fresh.example.com", stats.topDomains().get(0).qname());
        }
    }

    @Test
    void ringBufferCapsAtMaxEntriesAndReturnsNewestFirst() {
        try (QueryLogService service = QueryLogService.inMemory(3)) {
            long now = System.currentTimeMillis();
            for (int i = 1; i <= 5; i++) {
                service.append(entry(now, "q" + i + ".example.com", "NOERROR", false, false, ""));
            }
            QueryLogStats stats = service.statistics(10);
            assertEquals(3, stats.retainedEntries());
            List<QueryLogEntry> recent = service.recentEntries(10);
            assertEquals(3, recent.size());
            assertEquals("q5.example.com", recent.get(0).qname());
            assertEquals("q4.example.com", recent.get(1).qname());
            assertEquals("q3.example.com", recent.get(2).qname());
        }
    }

    @Test
    void recentEntriesRespectsLimit() {
        try (QueryLogService service = QueryLogService.inMemory(100)) {
            long now = System.currentTimeMillis();
            for (int i = 1; i <= 5; i++) {
                service.append(entry(now, "q" + i + ".example.com", "NOERROR", false, false, ""));
            }
            assertEquals(2, service.recentEntries(2).size());
            assertTrue(service.recentEntries(0).isEmpty());
        }
    }

    @Test
    void recentEntriesSupportsFilterPredicate() {
        try (QueryLogService service = QueryLogService.inMemory(100)) {
            long now = System.currentTimeMillis();
            service.append(entry(now, "example.com", "NOERROR", false, true, ""));
            service.append(entry(now, "ads.example.net", "FILTERED", true, false, "||ads.example.net^"));
            assertEquals(1, service.recentEntries(10, e -> e.qname().equals("example.com")).size());
            assertEquals(1, service.recentEntries(10, QueryLogEntry::blocked).size());
            assertTrue(service.recentEntries(10, e -> e.qname().equals("missing.com")).isEmpty());
        }
    }

    @Test
    void statsWindowFollowsConfiguredStatsRetentionHours() throws IOException {
        QueryLogConfig config = new QueryLogConfig(true, "data/querylog", 168, 100, 64, "MEMORY", 1);
        try (QueryLogService service = QueryLogService.create(config)) {
            long now = System.currentTimeMillis();
            service.append(entry(now - 2 * 3_600_000L, "old.example.com", "NOERROR", false, false, ""));
            service.append(entry(now, "now.example.com", "NOERROR", false, false, ""));
            assertEquals(1, service.statistics(10).total24h(), "1 小时统计窗口只应包含当前小时条目");
        }
    }

    @Test
    void clearEntriesAndStatisticsResetMemoryData() throws IOException {
        try (QueryLogService service = QueryLogService.inMemory(100)) {
            long now = System.currentTimeMillis();
            service.append(entry(now, "a.example.com", "NOERROR", false, false, ""));
            assertEquals(1, service.recentEntries(10).size());

            service.clearEntries();
            assertTrue(service.recentEntries(10).isEmpty());
            assertEquals(0, service.statistics(10).retainedEntries());

            service.append(entry(now, "b.example.com", "NOERROR", false, false, ""));
            service.clearStatistics();
            QueryLogStats stats = service.statistics(10);
            assertEquals(0, stats.total24h());
            assertEquals(0, stats.allTimeTotal());
        }
    }

    @Test
    void asynchronouslyPersistsToStoreAndFlushOnClose() throws IOException {
        Path dir = tempDir.resolve("qlog");
        QueryLogConfig config = new QueryLogConfig(true, dir.toString(), 7, 1000, 64, "JSONL");
        QueryLogService service = QueryLogService.create(config);
        long now = System.currentTimeMillis();
        for (int i = 0; i < 10; i++) {
            service.append(entry(now, "q" + i + ".example.com", "NOERROR", false, false, "rule-" + i));
        }
        service.close();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
        List<Path> files;
        do {
            files = Files.list(dir).filter(p -> p.toString().endsWith(".jsonl")).toList();
            if (!files.isEmpty() && Files.size(files.get(0)) > 0) {
                break;
            }
        } while (System.nanoTime() < deadline);
        assertFalse(files.isEmpty(), "应生成 JSONL 日志文件");
        List<String> lines = Files.readAllLines(files.get(0));
        assertEquals(10, lines.size());
        assertTrue(lines.get(0).contains("\"rule\":\"rule-0\""));
    }

    @Test
    void disabledConfigDropsEntries() throws IOException {
        QueryLogConfig disabled = new QueryLogConfig(false, tempDir.toString(), 7, 100, 16, "MEMORY");
        try (QueryLogService service = QueryLogService.create(disabled)) {
            service.append(entry(System.currentTimeMillis(), "a.com", "NOERROR", false, false, ""));
            assertEquals(0, service.statistics(10).allTimeTotal());
            assertTrue(service.recentEntries(10).isEmpty());
        }
    }

    @Test
    void configNormalizesInvalidValues() {
        QueryLogConfig config = new QueryLogConfig(true, " ", -1, -5, -5, "unknown");
        assertEquals("data/querylog", config.path());
        assertEquals(168, config.retentionHours());
        assertEquals(100_000, config.maxEntries());
        assertEquals(8_192, config.bufferSize());
        assertEquals(QueryLogConfig.STORAGE_JSONL, config.storageType());
        assertTrue(config.fileBacked());
        assertFalse(QueryLogConfig.memoryOnly(10).fileBacked());
    }

    @Test
    void dayBasedConvenienceConstructorConvertsToHours() {
        QueryLogConfig config = new QueryLogConfig(true, "data/querylog", 30);
        assertEquals(720, config.retentionHours(), "30 天应换算为 720 小时存储");
    }
}