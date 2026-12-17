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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * B4+B5 审计降级文件与高危清空一致性（阻塞项负例）：
 * <ol>
 *   <li>B4-a：fallback 有积压 → 高危清空物理截断文件 → salvage/close 绝不复活旧记录；</li>
 *   <li>B4-b：清空后并发窗口补写的 ts&lt;=cutoff 旧行 → salvage 按截断线丢弃
 *       （fallbackDiscarded 计数），绝不落库；</li>
 *   <li>B5-1：SQLite 落库失败 → 批次回落降级文件 + dbWriteFailures 递增 + 零丢弃；</li>
 *   <li>B5-2：fallback 消费时 DB 失败 → 文件不截断（journal），恢复后重放不丢。</li>
 * </ol>
 */
class AuditLogClearSalvageTest {

    @TempDir
    Path tempDir;

    private SqliteStorage storage;
    private AuditLogService service;

    private Path fallback() {
        return tempDir.resolve("audit_fallback.log");
    }

    private Path dbFile() {
        return tempDir.resolve("yiandns.db");
    }

    private AuditLogService openCompliant(SqliteStorage store) {
        // 8 参构造：合规开启 + 降级文件启用（close 排空/捞取路径可用）
        return new AuditLogService(store, new AuditLogDao(), 8, null, fallback(),
                () -> true, null, null);
    }

    /** fallback 单行（6 字段，与 escapeField 格式一致）。 */
    private static String fallbackLine(long ts, String action) {
        return ts + "|old-user|198.51.100.7|" + action + "|target|legacy-detail\n";
    }

    @AfterEach
    void tearDown() throws Exception {
        if (service != null) {
            service.close();
            service = null;
        }
        if (storage != null) {
            storage.close();
            storage = null;
        }
    }

    // B4-a：高危清空必须物理截断 fallback 文件，salvage/close 后旧记录绝不复活
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("B4：高危清空截断降级文件，salvage/close 不复活旧审计")
    void clearWithAuditTruncatesFallbackSoOldRecordsNeverRevive() throws Exception {
        storage = SqliteStorage.open(dbFile());
        service = openCompliant(storage);
        // 模拟队列满产物：2 条旧审计滞留降级文件（尚未落库）
        Files.writeString(fallback(), fallbackLine(System.currentTimeMillis() - 60_000L, "OLD_A")
                + fallbackLine(System.currentTimeMillis() - 50_000L, "OLD_B"),
                StandardCharsets.UTF_8);
        assertTrue(Files.size(fallback()) > 0, "前置：降级文件有积压");

        AuditLogService.ClearResult result = service.clearWithAudit(
                "admin", "127.0.0.1", "security-officer", null, "salvage-test");
        assertTrue(result.cleared());
        assertEquals(0L, Files.size(fallback()),
                "高危清空必须物理截断降级文件（旧审计不得经 salvage 复活）");

        // 触发后台捞取与 close 排空两条消费路径
        Thread.sleep(600);
        service.close();
        service = null;

        // 重开：库中只能有清空事件，绝不出现 OLD_A/OLD_B
        try (SqliteStorage reopened = SqliteStorage.open(dbFile())) {
            AuditLogService reopenedService = openCompliant(reopened);
            try {
                List<AuditLogRecord> rows = reopenedService.recent(50);
                assertEquals(1, rows.size(), "清空后只应保留清空事件本身: " + rows);
                assertEquals("AUDIT_LOG_CLEAR", rows.get(0).action());
                assertTrue(rows.stream().noneMatch(r -> "OLD_A".equals(r.action())
                                || "OLD_B".equals(r.action())),
                        "旧 fallback 记录绝不允许复活: " + rows);
            } finally {
                reopenedService.close();
            }
        }
    }

    // B4-b：cutoff 兜底——清空后补写 ts<=cutoff 的旧行，salvage 按截断线丢弃不落库
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("B4：cutoff 截断线丢弃清空前旧 fallback 行（fallbackDiscarded 计数）")
    void cutoffDiscardsPreClearFallbackRowsOnSalvage() throws Exception {
        storage = SqliteStorage.open(dbFile());
        service = openCompliant(storage);
        AuditLogService.ClearResult result = service.clearWithAudit(
                "admin", "127.0.0.1", "security-officer", null, "cutoff-test");
        assertTrue(result.cleared());

        // 模拟并发窗口：清空截断之后、salvage 之前补写的「清空前时间戳」旧行
        Files.writeString(fallback(), fallbackLine(1_000L, "ZOMBIE_ROW"),
                StandardCharsets.UTF_8);

        // 等待后台 salvage 消费（cutoff 过滤：直接消费删除、不入队不落库）
        long deadline = System.currentTimeMillis() + 20_000L;
        while (System.currentTimeMillis() < deadline && Files.size(fallback()) > 0) {
            Thread.sleep(100);
        }
        assertEquals(0L, Files.size(fallback()), "salvage 必须消费掉该行（按 cutoff 丢弃）");
        assertTrue(service.fallbackDiscardedCount() >= 1,
                "cutoff 丢弃必须计数: discarded=" + service.fallbackDiscardedCount());

        // ZOMBIE 行绝不落库：仅清空事件 1 条
        service.flushNow();
        Thread.sleep(300);
        List<AuditLogRecord> rows = service.recent(50);
        assertTrue(rows.stream().noneMatch(r -> "ZOMBIE_ROW".equals(r.action())),
                "cutoff 丢弃的旧行绝不允许落库: " + rows);
    }

    // B5-1：SQLite 落库失败 → 批次回落降级文件 + dbWriteFailures 递增 + 零丢弃
    @Test
    @DisplayName("B5：DB 写失败批次回落降级文件，失败计数递增且不丢弃")
    void dbWriteFailureFallsBackToJournalWithCounter() throws Exception {
        storage = SqliteStorage.open(dbFile());
        service = openCompliant(storage);
        long failuresBefore = service.dbWriteFailureCount();

        // 模拟 DB 故障：直接删表使下一次 executeWrite 抛 SQLException
        storage.executeWrite(connection -> {
            try (var statement = connection.createStatement()) {
                return statement.executeUpdate("DROP TABLE audit_logs");
            }
        });

        assertTrue(service.record("admin", "127.0.0.1", "DB_FAIL_EVENT", "t", "details"),
                "record 入队必须成功");
        service.flushNow();

        assertTrue(service.dbWriteFailureCount() > failuresBefore,
                "落库失败必须计数: " + service.dbWriteFailureCount());
        assertTrue(Files.exists(fallback()) && Files.size(fallback()) > 0,
                "失败批次必须回落降级文件（司法留痕不丢）");
        String content = Files.readString(fallback(), StandardCharsets.UTF_8);
        assertTrue(content.contains("DB_FAIL_EVENT"),
                "回落内容必须包含失败批次: " + content);
        assertEquals(0, service.droppedCount(),
                "回落成功时不得计入丢弃（dropped 必须为 0）");
    }

    // B5-2：fallback 消费时 DB 失败 → 文件不截断（journal），恢复后重放不丢
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("B5：消费时 DB 失败保留文件（先确认落库再截断），恢复后重放不丢")
    void journalKeepsFileWhenCommitFailsThenReplaysAfterRecovery() throws Exception {
        // 预写 2 行待消费记录（模拟重启后遗留的降级文件）
        Files.writeString(fallback(), fallbackLine(System.currentTimeMillis() - 10_000L, "PEND_1")
                + fallbackLine(System.currentTimeMillis() - 9_000L, "PEND_2"),
                StandardCharsets.UTF_8);

        storage = SqliteStorage.open(dbFile());
        service = openCompliant(storage);
        // 制造 DB 故障后 close：close 排空尝试落库 → 失败 → 必须保留文件（journal）
        storage.executeWrite(connection -> {
            try (var statement = connection.createStatement()) {
                return statement.executeUpdate("DROP TABLE audit_logs");
            }
        });
        long failuresBefore = service.dbWriteFailureCount();
        service.close();
        long failuresAfterClose = service.dbWriteFailureCount();
        service = null;
        // 关闭故障连接再重开：否则句柄泄漏导致 @TempDir 清理失败
        storage.close();
        storage = null;

        assertTrue(failuresAfterClose > failuresBefore,
                "close 排空的落库失败必须计数: before=" + failuresBefore
                        + " after=" + failuresAfterClose);
        assertTrue(Files.size(fallback()) > 0,
                "journal 语义：落库未确认前绝不截断降级文件");
        String kept = Files.readString(fallback(), StandardCharsets.UTF_8);
        assertTrue(kept.contains("PEND_1") && kept.contains("PEND_2"),
                "文件必须完整保留待重试: " + kept);

        // 恢复：重开存储（CREATE TABLE IF NOT EXISTS 重建表）→ salvage 重放
        storage = SqliteStorage.open(dbFile());
        service = openCompliant(storage);
        long deadline = System.currentTimeMillis() + 20_000L;
        while (System.currentTimeMillis() < deadline) {
            if (service.recent(10).stream().anyMatch(r -> "PEND_2".equals(r.action()))) {
                break;
            }
            Thread.sleep(100);
        }
        List<AuditLogRecord> rows = service.recent(10);
        assertTrue(rows.stream().anyMatch(r -> "PEND_1".equals(r.action())),
                "恢复后 PEND_1 必须重放落库: " + rows);
        assertTrue(rows.stream().anyMatch(r -> "PEND_2".equals(r.action())),
                "恢复后 PEND_2 必须重放落库: " + rows);
        assertEquals(0L, Files.size(fallback()), "重放成功后降级文件必须清空");
        assertFalse(Files.readString(fallback(), StandardCharsets.UTF_8).contains("PEND_1"),
                "已落库内容不得残留在降级文件");
    }
}