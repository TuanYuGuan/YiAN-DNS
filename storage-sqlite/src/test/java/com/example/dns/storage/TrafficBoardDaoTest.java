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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 流量看板数据层查询测试：客户端 IP Top 聚合（窗口过滤/降序稳定排序）与
 * 预测历史（同目标小时取最新一条、目标下界过滤）。
 */
class TrafficBoardDaoTest {

    private static final long HOUR = 3_600_000L;

    @Test
    void topClientsOrdersAndFiltersByWindow(@TempDir Path dir) throws Exception {
        try (SqliteStorage storage = SqliteStorage.open(dir.resolve("board.db"))) {
            QueryLogDao dao = new QueryLogDao();
            long now = System.currentTimeMillis();
            long since = now - 24 * HOUR;
            insertLog(storage, now - HOUR, "2001:db8::1");
            insertLog(storage, now - 2 * HOUR, "2001:db8::1");
            insertLog(storage, now - 3 * HOUR, "2001:db8::1");
            insertLog(storage, now - HOUR, "10.0.0.2");
            insertLog(storage, now - HOUR, "10.0.0.2");
            insertLog(storage, now - HOUR, "10.0.0.3");
            insertLog(storage, since - HOUR, "10.0.0.9");   // 窗口外：不得计入

            List<QueryLogDao.ClientHit> top = storage.executeRead(
                    c -> dao.topClients(c, since, 5));
            assertEquals(3, top.size(), "窗口外 IP 必须被时间谓词排除");
            assertEquals("2001:db8::1", top.get(0).clientIp());
            assertEquals(3L, top.get(0).hits());
            assertEquals("10.0.0.2", top.get(1).clientIp());
            assertEquals(2L, top.get(1).hits());
            assertEquals("10.0.0.3", top.get(2).clientIp());

            List<QueryLogDao.ClientHit> limited = storage.executeRead(
                    c -> dao.topClients(c, since, 2));
            assertEquals(2, limited.size(), "limit 钳制生效");
            // 并列计数按 IP 字典序稳定排序（多次刷新榜单不抖动的契约）
            List<QueryLogDao.ClientHit> tie = storage.executeRead(c -> {
                try (var ps = c.prepareStatement(
                        "DELETE FROM query_logs WHERE client_ip IN ('2001:db8::1','10.0.0.2')")) {
                    ps.executeUpdate();
                }
                return dao.topClients(c, since, 5);
            });
            assertEquals("10.0.0.3", tie.get(0).clientIp());
        }
    }

    @Test
    void recentPredictionsDedupsPerTargetAndFiltersWindow(@TempDir Path dir) throws Exception {
        try (SqliteStorage storage = SqliteStorage.open(dir.resolve("board.db"))) {
            MetricsPredictDao dao = new MetricsPredictDao();
            long anchor = System.currentTimeMillis() / HOUR * HOUR;
            long now = System.currentTimeMillis();
            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - HOUR, 1_000L, now));
            // 同一目标小时两条预测：只有最新一条可见
            storage.executeWrite(c -> dao.insertPrediction(
                    c, now - 7_200_000L, anchor - HOUR, 800L, false, 0.6, "v1"));
            storage.executeWrite(c -> dao.insertPrediction(
                    c, now - 3_600_000L, anchor - HOUR, 900L, true, 0.85, "v1"));
            // 目标小时在下界之外：排除
            storage.executeWrite(c -> dao.insertPrediction(
                    c, now - 26 * HOUR, anchor - 26 * HOUR, 1L, false, 0.5, "v1"));
            // 最新目标（尚未封口）不 JOIN 实际流量也应返回
            storage.executeWrite(c -> dao.insertPrediction(
                    c, now, anchor, 1_100L, false, 0.9, "v1"));

            List<MetricsPredictDao.PredictionRow> rows = storage.executeRead(
                    c -> dao.recentPredictions(c, anchor - 24 * HOUR, 24));
            assertEquals(2, rows.size(), "窗口外目标必须排除、同目标只留最新一条");
            assertEquals(anchor, rows.get(0).targetHourBucketMillis(), "按目标小时倒序");
            assertEquals(1_100L, rows.get(0).predictedHourlyCount());
            assertTrue(rows.get(0).predictedAtMs() > 0);
            assertEquals(900L, rows.get(1).predictedHourlyCount(), "同目标取 ID 最大者");
            assertTrue(rows.get(1).warning());
            assertEquals(0.85, rows.get(1).confidence(), 1e-9);
            // 24h 下界命中边界（含）：anchor-24h 有行时必须可见
            storage.executeWrite(c -> dao.insertPrediction(
                    c, now - 24 * HOUR, anchor - 24 * HOUR, 5L, false, 0.5, "v1"));
            assertEquals(3, storage.executeRead(
                    c -> dao.recentPredictions(c, anchor - 24 * HOUR, 24)).size());
        }
    }

    private static void insertLog(SqliteStorage storage, long timestampMs, String clientIp)
            throws Exception {
        storage.executeWrite(c -> {
            try (var ps = c.prepareStatement(
                    "INSERT INTO query_logs (timestamp, client_ip, domain, type, rcode,"
                            + " elapsed_ms, matched_rule, blocked, cached, upstream, protocol, answers)"
                            + " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")) {
                ps.setLong(1, timestampMs);
                ps.setString(2, clientIp);
                ps.setString(3, "example.com");
                ps.setString(4, "A");
                ps.setString(5, "NOERROR");
                ps.setLong(6, 5L);
                ps.setString(7, "");
                ps.setInt(8, 0);
                ps.setInt(9, 0);
                ps.setString(10, "9.9.9.9");
                ps.setString(11, "UDP");
                ps.setString(12, "");
                return ps.executeUpdate();
            }
        });
    }
}