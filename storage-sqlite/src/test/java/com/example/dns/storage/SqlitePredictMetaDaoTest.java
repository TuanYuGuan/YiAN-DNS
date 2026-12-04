/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 预测元数据 KV 表与小时聚合查询测试：labelMax 持久化的 SQL 层事实。
 */
class SqlitePredictMetaDaoTest {

    @Test
    void metaTableAutoCreated(@TempDir Path dir) throws Exception {
        try (SqliteStorage storage = SqliteStorage.open(dir.resolve("meta.db"))) {
            Long n = storage.executeRead(c -> {
                try (var rs = c.createStatement().executeQuery( "SELECT COUNT(*) FROM prediction_meta")) {
                    return rs.next() ? rs.getLong(1) : -1L;
                }
            });
            assertEquals(0L, n, "prediction_meta 应随库自动建表且初始为空");
        }
    }

    @Test
    void metaUpsertKeepsLatestValue(@TempDir Path dir) throws Exception {
        try (SqliteStorage storage = SqliteStorage.open(dir.resolve("meta.db"))) {
            SqlitePredictMetaDao dao = new SqlitePredictMetaDao();
            long now = System.currentTimeMillis();
            storage.executeWrite(c -> dao.upsert(c, "label_max", 6_000_000.0, now));
            storage.executeWrite(c -> dao.upsert(c, "last_calibration_time", now, now));

            Double max = storage.executeRead(c -> dao.read(c, "label_max"));
            assertEquals(6_000_000.0, max);
            storage.executeWrite(c -> dao.upsert(c, "label_max", 9_500_000.0, now + 1000));
            Double updated = storage.executeRead(c -> dao.read(c, "label_max"));
            assertEquals(9_500_000.0, updated, "同键必须覆盖更新，只增不重复");
            long metaRows = storage.executeRead(
                    c -> count(c, "SELECT COUNT(*) FROM prediction_meta WHERE key='label_max'"));
            assertEquals(1L, metaRows);

            Double missing = storage.executeRead(c -> dao.read(c, "nope"));
            assertNull(missing, "缺键必须返回 null（引擎侧兜底判据）");

            Map<String, Double> all = storage.executeRead(dao::readAll);
            assertEquals(2, all.size());
        }
    }

    @Test
    void hourAggregateMatchesWindow(@TempDir Path dir) throws Exception {
        try (SqliteStorage storage = SqliteStorage.open(dir.resolve("meta.db"))) {
            MetricsPredictDao dao = new MetricsPredictDao();
            long anchor = System.currentTimeMillis() / 3_600_000L * 3_600_000L;
            long now = System.currentTimeMillis();
            // 三小时：100 / 200 / 400，窗口起点=anchor-2H 应排除 3H 前的 50
            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - 3 * 3_600_000L, 50L, now));
            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - 2 * 3_600_000L, 100L, now));
            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - 3_600_000L, 200L, now));
            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor, 400L, now));

            MetricsPredictDao.HourAggregate agg = storage.executeRead(
                    c -> dao.selectHourAggregateSince(c, anchor - 2 * 3_600_000L));
            assertEquals(3L, agg.rows());
            assertEquals(400.0, agg.maxCount(), 0.001);
            assertEquals((100.0 + 200.0 + 400.0) / 3.0, agg.meanCount(), 0.001);

            MetricsPredictDao.HourAggregate empty = storage.executeRead(
                    c -> dao.selectHourAggregateSince(c, anchor + 10 * 3_600_000L));
            assertEquals(0L, empty.rows());
            assertEquals(0.0, empty.maxCount(), 0.0);
            assertEquals(0.0, empty.meanCount(), 0.0);
        }
    }

    private static long count(java.sql.Connection c, String sql) throws java.sql.SQLException {
        try (var rs = c.createStatement().executeQuery(sql)) {
            return rs.next() ? rs.getLong(1) : -1L;
        }
    }
}