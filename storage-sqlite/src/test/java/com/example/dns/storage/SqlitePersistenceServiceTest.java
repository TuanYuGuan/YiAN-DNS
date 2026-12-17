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
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SQLite 持久化核心行为测试：自动建表/WAL、统计 UPSERT 与重启恢复回调、
 * 三表独立保留期清理 + 空间回收、close（等价 ShutdownHook 排空）不丢数据。
 */
class SqlitePersistenceServiceTest {

    private static final long DAY_MS = 86_400_000L;

    @TempDir
    Path tempDir;

    private SqlitePersistenceService service;

    @AfterEach
    void tearDown() {
        if (service != null) {
            service.close();
        }
    }

    /**
     * 打开服务；statsCollector 可空（空时不启动统计循环，避免测试间干扰）。
     */
    private SqlitePersistenceService newService(long statsMs, long queryMs, long auditMs,
                                                Map<String, Double> stats)
            throws IOException, SQLException {
        SqlitePersistenceService.Builder builder = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .statisticsRetentionMillis(statsMs)
                .queryLogRetentionMillis(queryMs)
                .auditLogRetentionMillis(auditMs);
        if (stats != null) {
            builder.statsCollector(() -> stats);
        }
        return builder.open();
    }

    /**
     * 与 {@link #newService} 相同但关闭启动即时清理：retention 用例先插入过期行再断言
     * 删除计数，若允许后台 startup cleanup 并发首轮删除，虚拟线程调度时机决定谁删到行，
     * 计数断言在「后台先删」时归 0（2026-12-01 全量回归确定性复现的竞态）。禁用后
     * 清理只由测试线程显式触发，结果确定。
     */
    private SqlitePersistenceService newServiceDeterministic(long statsMs, long queryMs,
                                                             long auditMs, Map<String, Double> stats)
            throws IOException, SQLException {
        SqlitePersistenceService.Builder builder = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .statisticsRetentionMillis(statsMs)
                .queryLogRetentionMillis(queryMs)
                .auditLogRetentionMillis(auditMs)
                .cleanupOnStartup(false);
        if (stats != null) {
            builder.statsCollector(() -> stats);
        }
        return builder.open();
    }

    @Test
    @DisplayName("连接初始化即开启 WAL；重复打开同一文件建表幂等、数据延续")
    void walEnabledAndDdlIdempotent() throws Exception {
        service = newService(DAY_MS * 30, DAY_MS * 7, DAY_MS * 90,
                Map.of(SqlitePersistenceService.KEY_LIFETIME_FAILURES, 5.0d));
        String mode = service.storage().executeRead(connection -> {
            try (var st = connection.createStatement();
                 var rs = st.executeQuery("PRAGMA journal_mode")) {
                return rs.next() ? rs.getString(1) : "";
            }
        });
        assertEquals("wal", mode.toLowerCase());
        service.close();
        service = null;
        // 重开同一文件：CREATE TABLE IF NOT EXISTS 幂等，且上一实例数据仍在
        service = newService(DAY_MS * 30, DAY_MS * 7, DAY_MS * 90, null);
        Map<String, Double> stats = service.storage()
                .executeRead(conn -> new StatisticsDao().selectAll(conn));
        assertEquals(5.0d, stats.get(SqlitePersistenceService.KEY_LIFETIME_FAILURES));
    }

    @Test
    @DisplayName("空库自动建表后统计可 UPSERT：重复刷盘按 metric_name 合并为一行")
    void statisticsUpsertIsIdempotentMerge() throws Exception {
        service = newService(DAY_MS * 30, DAY_MS * 7, DAY_MS * 90, Map.of(
                SqlitePersistenceService.KEY_COUNTER_PREFIX + "dns.query.total", 42.0d,
                SqlitePersistenceService.KEY_LIFETIME_FAILURES, 7.0d,
                SqlitePersistenceService.KEY_LIFETIME_PEAK_COUNT, 210.0d));
        service.flushStatisticsNow();
        service.flushStatisticsNow();
        Map<String, Double> stats = service.storage()
                .executeRead(conn -> new StatisticsDao().selectAll(conn));
        assertEquals(3, stats.size());
        assertEquals(42.0d,
                stats.get(SqlitePersistenceService.KEY_COUNTER_PREFIX + "dns.query.total"));
        assertEquals(210.0d,
                stats.get(SqlitePersistenceService.KEY_LIFETIME_PEAK_COUNT));
    }

    @Test
    @DisplayName("restoreStatistics：重启后把持久化统计回调给 seed 逻辑（重启不丢失）")
    void restoreFeedsSeeder() throws Exception {
        service = newService(DAY_MS * 30, DAY_MS * 7, DAY_MS * 90,
                Map.of(SqlitePersistenceService.KEY_LIFETIME_FAILURES, 9.0d));
        service.flushStatisticsNow();
        service.close();
        service = null;

        java.util.concurrent.atomic.AtomicReference<Map<String, Double>> seeded =
                new java.util.concurrent.atomic.AtomicReference<>();
        service = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .statsRestorer(seeded::set)
                .open();
        // open() 本身不自动 seed，由装配方显式调用（dns-proxy 启动时序）
        int restored = service.restoreStatistics();
        assertEquals(1, restored);
        assertEquals(9.0d, seeded.get().get(SqlitePersistenceService.KEY_LIFETIME_FAILURES));
    }

    @Test
    @DisplayName("独立保留期：三表按各自阈值清理过期行，未过期保留，并执行空间回收")
    void retentionCleanupsAreIndependent() throws Exception {
        long now = System.currentTimeMillis();
        // 禁用 startup cleanup：删除计数只能来自本用例 147 行的显式 cleanupOnce（确定性）
        service = newServiceDeterministic(DAY_MS, 2 * DAY_MS, 3 * DAY_MS,
                Map.of(SqlitePersistenceService.KEY_COUNTER_PREFIX + "alive", 1.0d));
        // 先刷入未过期统计（updated_at=now），再插入过期行
        service.flushStatisticsNow();

        SqliteStorage storage = service.storage();
        storage.executeWrite(conn ->
                new StatisticsDao().bulkUpsert(conn, Map.of("stale.metric", 1.0d), now - 2 * DAY_MS));
        storage.executeWrite(conn -> new QueryLogDao().batchInsert(conn,
                List.of(entry(now - 3 * DAY_MS), entry(now - DAY_MS))));
        storage.executeWrite(conn -> new AuditLogDao().batchInsert(conn,
                List.of(new AuditLogRecord(now - 4 * DAY_MS, "admin", "OLD", "t", ""),
                        new AuditLogRecord(now, "admin", "NEW", "t", ""))));

        Map<String, Object> report = service.cleanupOnce();

        // 统计阈值 1 天：2 天前的 stale 被删，刚刷的 alive 保留（updated_at≈now）
        assertEquals(1, report.get("statisticsDeleted"));
        // 解析日志阈值 2 天：3 天前的删，1 天前的留
        assertEquals(1, report.get("queryLogsDeleted"));
        // 操作日志阈值 3 天：4 天前的删，刚写入的留
        assertEquals(1, report.get("auditLogsDeleted"));
        assertEquals(1, service.queryLogCount());
        assertEquals(1, service.auditCount());
        assertFalse(report.get("vacuum").toString().isEmpty());

        Map<String, Double> stats = storage.executeRead(conn -> new StatisticsDao().selectAll(conn));
        assertFalse(stats.containsKey("stale.metric"));
        assertTrue(stats.containsKey(SqlitePersistenceService.KEY_COUNTER_PREFIX + "alive"));
    }

    @Test
    @DisplayName("审计留存动态供应器：开关切换后下一次清理按新阈值执行，不即时回缩历史")
    void auditRetentionSupplierFollowsSwitch() throws Exception {
        long now = System.currentTimeMillis();
        java.util.concurrent.atomic.AtomicLong threshold =
                new java.util.concurrent.atomic.AtomicLong(DAY_MS * 180);
        service = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .statisticsRetentionMillis(DAY_MS * 30)
                .queryLogRetentionMillis(DAY_MS * 7)
                .auditLogRetentionMillis(DAY_MS * 90)
                .auditLogRetentionMillisSupplier(threshold::get)
                .cleanupOnStartup(false)
                .open();

        service.storage().executeWrite(conn -> new AuditLogDao().batchInsert(conn, List.of(
                new AuditLogRecord(now - 200 * DAY_MS, "admin", "OLD_200D", "t", ""),
                new AuditLogRecord(now - 100 * DAY_MS, "admin", "OLD_100D", "t", ""),
                new AuditLogRecord(now, "admin", "FRESH", "t", ""))));

        // 合规开启阈值 180d：仅删除 200 天前记录，100 天前保留
        Map<String, Object> first = service.cleanupOnce();
        assertEquals(1, first.get("auditLogsDeleted"));
        assertEquals(2, service.auditCount());
        assertEquals(DAY_MS * 180,
                service.retentionMillisSnapshot().get("auditLogs").longValue());

        // 关闭合规：切换瞬间不立即删除任何记录，下一次清理才按 90d 阈值删除 100 天前记录
        threshold.set(DAY_MS * 90);
        assertEquals(2, service.auditCount(), "开关切换不得即时回缩删除历史记录");
        Map<String, Object> second = service.cleanupOnce();
        assertEquals(1, second.get("auditLogsDeleted"));
        assertEquals(1, service.auditCount());
        assertEquals(DAY_MS * 90,
                service.retentionMillisSnapshot().get("auditLogs").longValue());
    }

    @Test
    @DisplayName("close 排空全部通道：未 flush 的解析 buffer、审计队列与最终统计快照零丢失")
    void closeDrainsQueuesWithoutDataLoss() throws Exception {
        long now = System.currentTimeMillis();
        service = newService(DAY_MS * 30, DAY_MS * 7, DAY_MS * 90,
                Map.of(SqlitePersistenceService.KEY_LIFETIME_FAILURES, 3.0d));
        // 解析日志：10 条仅入 store 内 buffer（阈值 512，不触发即时 flush）
        for (int i = 0; i < 10; i++) {
            service.queryLogStore().append(entry(now + i));
        }
        // 操作日志：20 条仅入内存队列
        for (int i = 0; i < 20; i++) {
            assertTrue(service.auditLog().record("admin", "OP_" + i, "target", ""));
        }
        service.close();
        service = null;

        try (SqliteStorage reopened = SqliteStorage.open(tempDir.resolve("yiandns.db"))) {
            assertEquals(10, reopened.executeRead(new QueryLogDao()::count));
            assertEquals(20, reopened.executeRead(new AuditLogDao()::count));
            Map<String, Double> stats = reopened.executeRead(conn -> new StatisticsDao().selectAll(conn));
            assertEquals(3.0d, stats.get(SqlitePersistenceService.KEY_LIFETIME_FAILURES));
        }
    }

    @Test
    @DisplayName("loadRecent 按时间升序回填，供查询日志环形缓冲 bootstrap")
    void loadRecentReturnsChronologicalAscending() throws Exception {
        long now = System.currentTimeMillis();
        service = newService(DAY_MS * 30, DAY_MS * 7, DAY_MS * 90, null);
        for (int i = 0; i < 5; i++) {
            service.queryLogStore().append(entry(now + i * 1_000L));
        }
        service.queryLogStore().flush();
        List<QueryLogEntry> recent = service.queryLogStore().loadRecent(3);
        assertEquals(3, recent.size());
        assertEquals(now + 2_000L, recent.get(0).timestampEpochMs());
        assertEquals(now + 4_000L, recent.get(2).timestampEpochMs());
    }

    @Test
    @DisplayName("builder 缺少 dbFile 时快速失败")
    void builderRejectsMissingDbFile() {
        assertThrows(IllegalStateException.class,
                () -> SqlitePersistenceService.builder().open());
    }

    private static QueryLogEntry entry(long timestampMs) {
        return new QueryLogEntry(timestampMs, "10.0.0.1", "a.example.com", "A",
                "NOERROR", false, true, "223.5.5.5:53", 12);
    }
}