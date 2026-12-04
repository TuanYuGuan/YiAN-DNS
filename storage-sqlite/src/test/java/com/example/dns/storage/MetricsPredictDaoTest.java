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
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * MLP 预测两表 DAO 测试：小时流量 UPSERT 幂等、窗口读取、
 * 「预测 vs 封口实际」配对（同目标只取最新一条）、保留期清理，
 * 以及每小时 {@code cleanupOnce} 联动两表的删除计数与报告键。
 */
class MetricsPredictDaoTest {

    private static final long HOUR = 3_600_000L;

    /** 整点对齐的锚点（本小时起点）。 */
    private static long hourAnchor() {
        return System.currentTimeMillis() / HOUR * HOUR;
    }

    @Test
    void hourTrafficUpsertKeepsLatestAndFiltersWindow(@TempDir Path dir) throws Exception {
        try (SqliteStorage storage = SqliteStorage.open(dir.resolve("predict.db"))) {
            MetricsPredictDao dao = new MetricsPredictDao();
            long anchor = hourAnchor();
            long now = System.currentTimeMillis();

            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - HOUR, 200L, now));
            int second = storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - HOUR, 500L, now));
            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - 2 * HOUR, 300L, now));
            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - 10 * HOUR, 111L, now));
            assertEquals(1, second, "同桶重复写入只覆盖不追加");

            Map<Long, Long> recent = storage.executeRead(c -> dao.loadHourTrafficSince(c, anchor - 2 * HOUR));
            assertEquals(2, recent.size(), "窗口外（10 小时前）的桶不得混入");
            assertEquals(500L, recent.get(anchor - HOUR));
            assertEquals(300L, recent.get(anchor - 2 * HOUR));
            // 升序稳定（LinkedHashMap 保序）
            assertEquals(anchor - 2 * HOUR, recent.keySet().iterator().next().longValue());
        }
    }

    @Test
    void sealedPairsJoinActualAndTakeLatestPerTarget(@TempDir Path dir) throws Exception {
        try (SqliteStorage storage = SqliteStorage.open(dir.resolve("predict.db"))) {
            MetricsPredictDao dao = new MetricsPredictDao();
            long anchor = hourAnchor();
            long now = System.currentTimeMillis();
            long closedHour = anchor - 2 * HOUR;      // 已封口目标
            long openHour = anchor;                   // 尚未封口（实际流量缺行）

            storage.executeWrite(c -> dao.upsertHourTraffic(c, closedHour, 1_000L, now));
            // 同一目标两条预测：后写者（id 更大）必须胜出
            storage.executeWrite(c -> dao.insertPrediction(c, now - 7_200_000L, closedHour, 900L, false, 0.9, "v1"));
            storage.executeWrite(c -> dao.insertPrediction(c, now - 3_600_000L, closedHour, 1_100L, true, 0.8, "v1"));
            // 目标小时无实际行 → 不配对
            storage.executeWrite(c -> dao.insertPrediction(c, now, openHour, 1_234L, false, 0.7, "v1"));
            // 目标恰等于上界（开区间）→ 排除
            storage.executeWrite(c -> dao.insertPrediction(c, now, anchor - HOUR, 1L, false, 0.7, "v1"));
            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - HOUR, 2L, now));

            List<MetricsPredictDao.PredictionPair> pairs = storage.executeRead(
                    c -> dao.sealedPredictionPairs(c, anchor - HOUR, 48));
            assertEquals(1, pairs.size());
            assertEquals(1_100L, pairs.get(0).predictedCount(), "同目标必须取最新一条预测");
            assertEquals(1_000L, pairs.get(0).actualCount());
            long rowCount = storage.executeRead(dao::countPredictions);
            assertEquals(4L, rowCount, "去重只作用于配对查询，物理预测行恒为 4 条");
        }
    }

    @Test
    void retentionDeletesOldRows(@TempDir Path dir) throws Exception {
        try (SqliteStorage storage = SqliteStorage.open(dir.resolve("predict.db"))) {
            MetricsPredictDao dao = new MetricsPredictDao();
            long anchor = hourAnchor();
            long now = System.currentTimeMillis();

            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - 100 * HOUR, 1L, now));
            storage.executeWrite(c -> dao.upsertHourTraffic(c, anchor - HOUR, 2L, now));
            int hourDeleted = storage.executeWrite(
                    c -> dao.deleteHourTrafficBefore(c, anchor - 50 * HOUR));
            assertEquals(1, hourDeleted);
            assertEquals(1, storage.executeRead(
                    c -> dao.loadHourTrafficSince(c, anchor - 365 * HOUR)).size());

            long oldMs = now - 60L * 24 * 3_600_000L;
            storage.executeWrite(c -> dao.insertPrediction(c, oldMs, anchor - 60 * HOUR, 1L, false, 0.5, "v"));
            storage.executeWrite(c -> dao.insertPrediction(c, now, anchor - HOUR, 2L, true, 0.9, "v"));
            int predictionDeleted = storage.executeWrite(
                    c -> dao.deletePredictionsBefore(c, now - 30L * 24 * 3_600_000L));
            assertEquals(1, predictionDeleted);
            long remaining = storage.executeRead(dao::countPredictions);
            assertEquals(1L, remaining);
        }
    }

    /** 每小时清理任务联动两表：过期行删除并计入 report（保留口径 14d/30d）。 */
    @Test
    void cleanupOnceSweepsBothMetricTables(@TempDir Path dir) throws Exception {
        long anchor = hourAnchor();
        java.nio.file.Path db = dir.resolve("yiandns.db");
        SqlitePersistenceService service = SqlitePersistenceService.builder()
                .dbFile(db)
                .cleanupOnStartup(false)              // 消除启动清理与插入断言的竞态
                .open();
        try {
            MetricsPredictDao dao = new MetricsPredictDao();
            SqliteStorage storage = service.storage();
            long now = System.currentTimeMillis();
            // 过期：15 天前的小时流量 + 31 天前的预测；新鲜：上个小时
            long staleHour = anchor - 15L * 24 * HOUR;
            long freshHour = anchor - HOUR;
            storage.executeWrite(c -> dao.upsertHourTraffic(c, staleHour, 10L, now));
            storage.executeWrite(c -> dao.upsertHourTraffic(c, freshHour, 20L, now));
            storage.executeWrite(c -> dao.insertPrediction(c,
                    now - 31L * 24 * 3_600_000L, staleHour, 5L, false, 0.6, "v"));
            storage.executeWrite(c -> dao.insertPrediction(c, now, freshHour, 6L, false, 0.8, "v"));

            Map<String, Object> report = service.cleanupOnce();
            assertEquals(1, report.get("metricsHourlyTrafficDeleted"));
            assertEquals(1, report.get("metricsPredictionsDeleted"));
            assertEquals(1, storage.executeRead(
                    c -> dao.loadHourTrafficSince(c, anchor - 365 * HOUR)).size(), "新鲜小时必须保留");
            assertEquals(1L, storage.executeRead(dao::countPredictions));
            assertFalse(report.get("vacuum").toString().isEmpty());
            assertTrue(storage.dbFile().toFile().exists());
        } finally {
            service.close();
        }
    }

    @Test
    void nullishGuardsDoNotThrow(@TempDir Path dir) throws Exception {
        try (SqliteStorage storage = SqliteStorage.open(dir.resolve("predict.db"))) {
            MetricsPredictDao dao = new MetricsPredictDao();
            // limit<=0 被钳成至少 1，空表返回空集不异常
            List<MetricsPredictDao.PredictionPair> pairs = storage.executeRead(
                    c -> dao.sealedPredictionPairs(c, hourAnchor(), 0));
            assertEquals(0, pairs.size());
            assertEquals(0L, storage.executeRead(dao::countPredictions));
        }
    }
}