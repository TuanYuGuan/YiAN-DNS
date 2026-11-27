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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 查询日志服务测试（v1.1.0-Beta3：JSONL 通道已移除，唯一持久化路径为
 * 注入 {@link QueryLogStore}——此处以内存 fake store 模拟 SQLite store 契约：
 * append 攒批、flush/close 落盘、purge/clear 语义；真实 SQLite 通道由
 * storage-sqlite 模块测试覆盖）。
 */
class QueryLogServiceTest {

    private static final long HOUR_MS = 3_600_000L;

    /** 收集型 fake store：断言写线程 drain/flush/close 的投递顺序与数量。 */
    private static final class RecordingStore implements QueryLogStore {
        final List<QueryLogEntry> received = new ArrayList<>();
        final AtomicInteger flushes = new AtomicInteger();
        final AtomicInteger purges = new AtomicInteger();
        volatile boolean closed;

        @Override
        public synchronized void append(QueryLogEntry entry) {
            received.add(entry);
        }

        @Override
        public void flush() {
            flushes.incrementAndGet();
        }

        @Override
        public void purge() {
            purges.incrementAndGet();
        }

        @Override
        public synchronized void clear() {
            received.clear();
        }

        @Override
        public void close() {
            closed = true;
        }
    }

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
    @DisplayName("统计小时桶窗口按 statsRetentionHours 滚动")
    void statsWindowFollowsConfiguredStatsRetentionHours() {
        QueryLogConfig config = new QueryLogConfig(true, 100, 64, 1);
        try (QueryLogService service = QueryLogService.create(config, null)) {
            long now = System.currentTimeMillis();
            service.append(entry(now - 2 * HOUR_MS, "old.example.com", "NOERROR", false, false, ""));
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
    @DisplayName("异步批量投递至 store 且 close 排空剩余队列（SQLite 通道同构契约）")
    void asynchronouslyPersistsToStoreAndFlushOnClose() {
        RecordingStore store = new RecordingStore();
        QueryLogConfig config = new QueryLogConfig(true, 1000, 64, 24);
        QueryLogService service = QueryLogService.create(config, store);
        long now = System.currentTimeMillis();
        for (int i = 0; i < 10; i++) {
            service.append(entry(now, "q" + i + ".example.com", "NOERROR", false, false, "rule-" + i));
        }
        service.close();
        synchronized (store) {
            assertEquals(10, store.received.size(), "close 必须排空写队列投递全部条目");
            assertTrue(store.received.get(0).matchedRule().startsWith("rule-"));
        }
        assertTrue(store.flushes.get() > 0, "写线程应周期性 flush（批量事务提交点）");
        assertTrue(store.closed, "store.close 必须由服务关闭触发");
    }

    @Test
    @DisplayName("bootstrap 回填历史条目可被 recentEntries 检索（重启不丢失）")
    void bootstrapRestoresRingBufferForDisplay() {
        QueryLogService service = QueryLogService.create(new QueryLogConfig(true, 100, 64, 24), null);
        long now = System.currentTimeMillis();
        service.bootstrap(List.of(
                entry(now - 2_000L, "hist1.example.com", "NOERROR", false, false, ""),
                entry(now - 1_000L, "hist2.example.com", "NXDOMAIN", true, false, "||x^")));
        List<QueryLogEntry> recent = service.recentEntries(10);
        assertEquals(2, recent.size());
        assertEquals("hist2.example.com", recent.get(0).qname(), "回填后仍按最新在前");
        service.close();
    }

    @Test
    void disabledConfigDropsEntries() {
        QueryLogConfig disabled = new QueryLogConfig(false, 100, 16, 24);
        RecordingStore store = new RecordingStore();
        try (QueryLogService service = QueryLogService.create(disabled, store)) {
            service.append(entry(System.currentTimeMillis(), "a.com", "NOERROR", false, false, ""));
            assertEquals(0, service.statistics(10).allTimeTotal());
            assertTrue(service.recentEntries(10).isEmpty());
        }
        assertTrue(store.received.isEmpty(), "禁用后不得向 store 投递任何条目");
    }

    @Test
    @DisplayName("非法内存参数归一为默认值；defaults/memoryOnly 工厂语义")
    void configNormalizesInvalidValues() {
        QueryLogConfig config = new QueryLogConfig(true, -5, -5, 0);
        assertEquals(100_000, config.maxEntries());
        assertEquals(8_192, config.bufferSize());
        assertEquals(QueryLogConfig.DEFAULT_STATS_RETENTION_HOURS, config.statsRetentionHours());

        QueryLogConfig defaults = QueryLogConfig.defaults();
        assertTrue(defaults.enabled());
        assertEquals(100_000, defaults.maxEntries());

        QueryLogConfig memoryOnly = QueryLogConfig.memoryOnly(10);
        assertEquals(10, memoryOnly.maxEntries());
        assertFalse(memoryOnly.bufferSize() <= 0);
    }
}