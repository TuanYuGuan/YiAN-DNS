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

package com.example.dns.storage;

import com.example.dns.logging.QueryLogEntry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 「客户端 IP × 小时」物化桶测试：SUM 区间聚合、batch 内写放大合并、回填幂等、
 * 海量查询性能红线、7d 清理。
 */
class QueryHourAggregatorTest {

    private static final long HOUR = 3_600_000L;

    @TempDir
    Path tempDir;

    private SqlitePersistenceService service;

    @AfterEach
    void tearDown() {
        if (service != null) {
            service.close();
        }
    }

    private SqlitePersistenceService newService() throws IOException, SQLException {
        return SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .sldMinuteBackfillOnStartup(false)
                .queryHourBackfillOnStartup(false)
                .open();
    }

    private static QueryLogEntry entry(long ts, String ip) {
        return new QueryLogEntry(ts, ip, "a.example.com", "A", "NOERROR", false, false,
                "9.9.9.9", 5L, "", "UDP", "", "");
    }

    /** 走真实写路径（明细 + 同事务物化 IP 小时桶）。 */
    private void insertViaDao(List<QueryLogEntry> entries) throws SQLException {
        service.storage().executeWrite(connection ->
                new QueryLogDao(service.queryHour()).batchInsert(connection, entries));
    }

    /** 仅写明细、不物化（验证回填/性能与明细解耦）。 */
    private void insertDetailOnly(List<QueryLogEntry> entries) throws SQLException {
        service.storage().executeWrite(connection ->
                new QueryLogDao().batchInsert(connection, entries));
    }

    @Test
    @DisplayName("IP 排行读小时桶 SUM：跨小时累计与窗口过滤正确")
    void topClientsUsesHourBuckets() throws Exception {
        service = newService();
        long now = System.currentTimeMillis();
        insertViaDao(List.of(
                entry(now - 1 * HOUR, "1.1.1.1"),
                entry(now - 2 * HOUR, "1.1.1.1"),
                entry(now - 3 * HOUR, "1.1.1.1"),
                entry(now - 1 * HOUR, "2.2.2.2")));

        List<QueryLogDao.ClientHit> top = service.topClientIps(now - 24 * HOUR, 5);
        assertEquals(2, top.size());
        assertEquals("1.1.1.1", top.get(0).clientIp());
        assertEquals(3L, top.get(0).hits());
        assertEquals("2.2.2.2", top.get(1).clientIp());
        assertEquals(1L, top.get(1).hits());
        // 跨 3 个小时 → 3 行桶（+ 2.2.2.2 的 1 行）
        assertEquals(4L, service.queryHour().count(), "桶数=不同(IP,小时)组合");
    }

    @Test
    @DisplayName("batch 内同 IP 同小时合并：100 条只产生 1 行桶、计数 100（写放大收敛）")
    void batchCollapsesSameIpWithinHour() throws Exception {
        service = newService();
        long now = System.currentTimeMillis();
        List<QueryLogEntry> batch = new ArrayList<>(100);
        for (int i = 0; i < 100; i++) {
            batch.add(entry(now, "10.9.9.9"));
        }
        insertViaDao(batch);

        assertEquals(1L, service.queryHour().count(), "同批同 IP 同小时应只 UPSERT 一行");
        List<QueryLogDao.ClientHit> top = service.topClientIps(now - HOUR, 5);
        assertEquals(1, top.size());
        assertEquals(100L, top.get(0).hits());
    }

    @Test
    @DisplayName("历史回填幂等：重复回填不翻倍，SUM 等于明细计数")
    void backfillIsIdempotent() throws Exception {
        service = newService();
        long now = System.currentTimeMillis();
        insertDetailOnly(List.of(entry(now, "3.3.3.3"), entry(now, "3.3.3.3")));
        assertEquals(0L, service.queryHour().count(), "未经回填前桶为空");

        service.backfillQueryHourNow();
        long first = service.topClientIps(now - HOUR, 5).get(0).hits();
        service.backfillQueryHourNow();
        long second = service.topClientIps(now - HOUR, 5).get(0).hits();
        assertEquals(2L, first);
        assertEquals(2L, second, "重复回填必须幂等，不得累加成 4");
    }

    @Test
    @DisplayName("性能红线：8 万行明细回填后，Top5 SUM 查询 < 100ms 且与明细规模解耦")
    void largeVolumeQueryUnder100ms() throws Exception {
        service = newService();
        long now = System.currentTimeMillis();
        List<QueryLogEntry> batch = new ArrayList<>(80_000);
        for (int i = 0; i < 80_000; i++) {
            long ts = now - (i % 24) * HOUR;             // 分布在最近 24 小时
            String ip = "10.0.0." + (i % 50);           // 少量不同 IP
            batch.add(entry(ts, ip));
        }
        insertDetailOnly(batch);
        service.backfillQueryHourNow();

        long bucketRows = service.queryHour().count();
        assertTrue(bucketRows < 2_000L, "小时桶应远小于 8 万明细，实际=" + bucketRows);

        service.topClientIps(now - 24 * HOUR, 5);
        long start = System.nanoTime();
        List<QueryLogDao.ClientHit> top = service.topClientIps(now - 24 * HOUR, 5);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        System.out.println("[perf] IP Top5 SUM over " + bucketRows + " hour buckets (80000 detail) = "
                + elapsedMs + " ms");

        assertEquals(5, top.size());
        assertTrue(elapsedMs < 100L, "IP Top5 物化查询超 100ms 红线: " + elapsedMs + "ms");
    }

    @Test
    @DisplayName("清理机制：cleanupOnce 删除早于保留期（7d）的小时桶")
    void cleanupRemovesExpiredBuckets() throws Exception {
        service = newService();
        long now = System.currentTimeMillis();
        long oldHour = QueryHourAggregator.hourFloor(now - 8L * 24 * HOUR);
        long newHour = QueryHourAggregator.hourFloor(now);
        service.storage().executeWrite(connection -> {
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO qlog_hour (sld_type, sld, hour_ts, cnt) VALUES (?,?,?,?)")) {
                ps.setString(1, "client_ip");
                ps.setString(2, "old.ip");
                ps.setLong(3, oldHour);
                ps.setInt(4, 5);
                ps.executeUpdate();
                ps.setString(2, "new.ip");
                ps.setLong(3, newHour);
                ps.setInt(4, 1);
                ps.executeUpdate();
            }
            return null;
        });

        Map<String, Object> report = service.cleanupOnce();
        assertEquals(1, ((Number) report.get("queryHourDeleted")).intValue());
        assertEquals(1L, service.queryHour().count(), "新桶保留、旧桶删除");
    }
}