/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 综合日志存储测试：行数硬上限、队列满不阻塞、分页/时间/关键字查询准确性。
 */
class LogStorageTest {

    @TempDir
    Path tempDir;

    private SqlitePersistenceService service;

    @AfterEach
    void tearDown() {
        if (service != null) {
            service.close();
        }
    }

    private SqlitePersistenceService newService(int errorMaxRows, int slowMaxRows)
            throws IOException, SQLException {
        return SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .errorLogMaxRows(errorMaxRows)
                .slowLogMaxRows(slowMaxRows)
                // 消除启动清理与 cleanupOnce 计数断言的竞态（同 MetricsPredictDaoTest 口径）：
                // 背景 cleaner 线程启动即清一次，高负载下可能先于手动调用完成 trim，
                // 导致本用例断言的“本次 trimmed 计数”变为 0（行数终值正确但计数不可复现）。
                // 用例主体手动调用 cleanupOnce，禁用启动自动清理不削弱任何断言。
                .cleanupOnStartup(false)
                .open();
    }

    @Test
    @DisplayName("行数硬上限：cleanupOnce 只保留最新 N 行，旧数据被删除")
    void rowLimitKeepsNewestAndDeletesOldest() throws Exception {
        service = newService(100, 50);
        long now = System.currentTimeMillis();

        List<ErrorLogRecord> errors = new ArrayList<>();
        List<SlowLogRecord> slows = new ArrayList<>();
        for (int i = 0; i < 120; i++) {
            long ts = now - (120 - i) * 1_000L;
            errors.add(new ErrorLogRecord(ts, "ERROR", "java.lang.IllegalStateException", "e-" + i));
        }
        for (int i = 0; i < 80; i++) {
            long ts = now - (80 - i) * 1_000L;
            slows.add(new SlowLogRecord(ts, "192.0.2.1", "d-" + i + ".example.com", "A", 900));
        }
        service.storage().executeWrite(c -> new ErrorLogDao().batchInsert(c, errors));
        service.storage().executeWrite(c -> new SlowLogDao().batchInsert(c, slows));

        Map<String, Object> report = service.cleanupOnce();

        assertEquals(100L, service.errorLog().countAll());
        assertEquals(50L, service.slowLog().countAll());
        assertEquals(20, report.get("errorLogsTrimmed"));
        assertEquals(30, report.get("slowLogsTrimmed"));

        // 最新一条必须在，最旧一条必须已被删除
        List<ErrorLogRecord> latest = service.errorLog().query(LogQuery.latest(1));
        assertEquals("e-119", latest.get(0).message());
        List<SlowLogRecord> oldest = service.slowLog()
                .query(new LogQuery(0L, now - 79_000L, "", 50, 0));
        assertTrue(oldest.stream().noneMatch(record -> record.domain().equals("d-0.example.com")));

        // 二次清理幂等：没有超出上限时不再删除
        Map<String, Object> second = service.cleanupOnce();
        assertEquals(0, second.get("errorLogsTrimmed"));
        assertEquals(0, second.get("slowLogsTrimmed"));
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    @DisplayName("队列满时直接丢弃并计数，offer 不阻塞主线程")
    void boundedQueueDropsInsteadOfBlocking() throws Exception {
        service = newService(1_000, 1_000);

        // 容量下限 64（AsyncLogFlusher 内部 max(64, capacity)）；不启动消费者以稳定复现队列满
        SlowLogService slow = new SlowLogService(service.storage(), new SlowLogDao(),
                service.logSettings(), 4, false);
        long startNanos = System.nanoTime();
        int accepted = 0;
        for (int i = 0; i < 100; i++) {
            if (slow.maybeRecord(System.currentTimeMillis(), "198.51.100.7",
                    "slow-" + i + ".example.com", "A", 900)) {
                accepted++;
            }
        }
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;

        assertEquals(64, accepted, "容量 64，前 64 条入队");
        assertEquals(36, slow.droppedCount(), "其余 36 条丢弃并计数");
        assertEquals(64, slow.pendingCount());
        assertTrue(elapsedMs < 500, "100 次满队列 offer 应瞬时完成，实际 " + elapsedMs + "ms");

        // 未达阈值不入队（默认 500ms）
        assertFalse(slow.maybeRecord(System.currentTimeMillis(), "198.51.100.7",
                "fast.example.com", "A", 100));

        slow.close();
        assertEquals(64L, service.slowLog().countAll(), "关闭时排空队列并批量落盘");
    }

    @Test
    @DisplayName("分页查询：时间范围/关键字/total/offset 顺序准确")
    void paginationAndFiltersAreAccurate() throws Exception {
        service = newService(1_000, 1_000);

        List<ErrorLogRecord> records = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            long ts = (i + 1) * 1_000L;
            String message = i % 2 == 0 ? "boom-" + i : "ok-" + i;
            records.add(new ErrorLogRecord(ts, i % 2 == 0 ? "ERROR" : "WARN",
                    "java.io.IOException", message));
        }
        service.storage().executeWrite(c -> new ErrorLogDao().batchInsert(c, records));

        // 时间范围 [3000,7000] 共 5 条（7000/6000/5000/4000/3000），取第 2 页（offset=1, limit=2）
        LogQuery pageQuery = new LogQuery(3_000L, 7_000L, "", 2, 1);
        List<ErrorLogRecord> page = service.errorLog().query(pageQuery);
        assertEquals(2, page.size());
        assertEquals(6_000L, page.get(0).timestampEpochMs());
        assertEquals(5_000L, page.get(1).timestampEpochMs());
        assertEquals(5L, service.errorLog().count(pageQuery));

        // 关键字 "boom" 命中范围内 3000/5000/7000 三条，且时间降序
        LogQuery keywordQuery = new LogQuery(3_000L, 7_000L, "boom", 50, 0);
        List<ErrorLogRecord> filtered = service.errorLog().query(keywordQuery);
        assertEquals(3, filtered.size());
        assertEquals(7_000L, filtered.get(0).timestampEpochMs());
        assertEquals(5_000L, filtered.get(1).timestampEpochMs());
        assertEquals(3_000L, filtered.get(2).timestampEpochMs());
        assertEquals(3L, service.errorLog().count(keywordQuery));

        // limit 硬上限 500：即使请求 99999 也只按 500 查询
        assertEquals(LogQuery.MAX_LIMIT,
                new LogQuery(0L, Long.MAX_VALUE, "", 99_999, 0).limit());
    }

    @Test
    @DisplayName("操作日志 client_ip 列可写入并通过关键字检索")
    void auditClientIpIsPersistedAndSearchable() throws Exception {
        service = newService(1_000, 1_000);
        service.auditLog().record("admin", "203.0.113.9", "LOGIN_SUCCESS", "auth", "");
        service.auditLog().close();

        LogQuery query = new LogQuery(0L, Long.MAX_VALUE, "203.0.113.9", 50, 0);
        List<AuditLogRecord> records = service.auditLog().query(query);
        assertEquals(1, records.size());
        assertEquals("203.0.113.9", records.get(0).clientIp());
        assertEquals("admin", records.get(0).username());
    }

    @Test
    @DisplayName("清除保存数据：综合日志四表 clearUnifiedLogs 全清空（含 AI 疑似威胁）")
    void clearUnifiedLogsTruncatesAllFourTables() throws Exception {
        service = newService(1_000, 1_000);
        long now = System.currentTimeMillis();
        service.storage().executeWrite(c -> new ErrorLogDao().batchInsert(c, List.of(
                new ErrorLogRecord(now - 5_000L, "ERROR", "java.io.IOException", "boom"))));
        service.storage().executeWrite(c -> new RuntimeLogDao().batchInsert(c, List.of(
                new RuntimeLogRecord(now - 5_000L, "SERVICE_STARTED", "started"))));
        service.storage().executeWrite(c -> new SlowLogDao().batchInsert(c, List.of(
                new SlowLogRecord(now - 5_000L, "192.0.2.1", "slow.example.com", "A", 900))));
        service.storage().executeWrite(c -> new AiDgaLogDao().batchInsert(c, List.of(
                new AiDgaLogRecord(now - 5_000L, "192.0.2.1", "vuqenkmvqnkpcbnbjnnji.ctydoh.cn",
                        0.99))));
        assertEquals(1L, service.errorLog().countAll());
        assertEquals(1L, service.runtimeLog().countAll());
        assertEquals(1L, service.slowLog().countAll());
        assertEquals(1L, service.aiDgaLog().countAll(), "前置条件：AI 疑似威胁已落盘 1 行");

        service.clearUnifiedLogs();

        assertEquals(0L, service.errorLog().countAll());
        assertEquals(0L, service.runtimeLog().countAll());
        assertEquals(0L, service.slowLog().countAll());
        assertEquals(0L, service.aiDgaLog().countAll(), "清除保存数据必须清空 AI 疑似威胁表");
    }

    @Test
    @DisplayName("AI 疑似威胁 clearAll：队列未落盘条目被丢弃，close 排空后不清「复活」")
    void aiDgaClearAllDropsPendingQueueEntries() throws Exception {
        service = newService(1_000, 1_000);
        // 不启动消费者的构造：offer 后条目确定滞留队列，clearAll→close 时序无竞态
        AiDgaLogService stopped = new AiDgaLogService(service.storage(), new AiDgaLogDao(),
                64, false);
        assertTrue(stopped.record("198.51.100.7", "pending-dga.example.cn", 0.95));
        assertEquals(1, stopped.pendingCount());

        stopped.clearAll();
        assertEquals(0, stopped.pendingCount(), "清表必须同时丢弃未落盘队列条目");

        stopped.close();
        assertEquals(0L, service.aiDgaLog().countAll(),
                "清表后 close 排空（已空）不得写回旧条目");
    }

    @Test
    @DisplayName("AI 概率定点回查：MAX(id) 同域取最新一条，窗口外/未命中域名不进 map")
    void latestProbabilityByDomainsPicksNewestPerDomain() throws Exception {
        service = newService(1_000, 1_000);
        long now = System.currentTimeMillis();
        service.storage().executeWrite(c -> new AiDgaLogDao().batchInsert(c, List.of(
                new AiDgaLogRecord(now - 9_000L, "192.0.2.1", "old.latest.cn", 0.40),
                new AiDgaLogRecord(now - 8_000L, "192.0.2.1", "old.latest.cn", 0.55),
                new AiDgaLogRecord(now - 5_000L, "192.0.2.1", "old.latest.cn", 0.989),
                new AiDgaLogRecord(now - 7_200_000L, "192.0.2.1", "out.window.cn", 0.77),
                new AiDgaLogRecord(now - 4_000L, "192.0.2.1", "second.domain.cn", 0.66))));
        Map<String, Double> probs = service.aiDgaLog().latestProbabilityByDomains(
                List.of("old.latest.cn", "out.window.cn", "never.recorded.cn", "second.domain.cn"),
                now - 3_600_000L, now);
        assertEquals(2, probs.size(), "窗口外 out.window.cn 与未命中 never.recorded.cn 不得进 map");
        assertEquals(0.989, probs.get("old.latest.cn"), 1e-9, "同域多行必须取 MAX(id) 最新一条");
        assertEquals(0.66, probs.get("second.domain.cn"), 1e-9, "多域各自独立取最新");
        assertTrue(service.aiDgaLog().latestProbabilityByDomains(
                        List.of(), now - 3_600_000L, now).isEmpty(),
                "空域名集合必须即刻返回空 map（不发起 SQL）");
    }
}