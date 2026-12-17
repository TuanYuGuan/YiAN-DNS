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
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P0-5 审计防删改（C3）：
 * <ul>
 *   <li>合规开启：prev_hash 链写入、链完整性校验、篡改/删除可检测；</li>
 *   <li>合规开启：clear-query-log 不清 audit_logs，高危清空保留清空事件；</li>
 *   <li>append-only 文件双写、syslog 可选配置不影响 SQLite；</li>
 *   <li>合规关闭：clear-query-log 恢复清空 audit_logs，无哈希链/无双写。</li>
 * </ul>
 */
class AuditLogAntiTamperTest {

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

    private SqlitePersistenceService open(boolean compliance, boolean cleanupOnStartup,
                                          long auditRetentionMs, Path trailFile)
            throws Exception {
        return SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(cleanupOnStartup)
                .auditLogRetentionMillis(auditRetentionMs)
                .complianceEnabledSupplier(() -> compliance)
                .auditTrailFile(trailFile)
                .open();
    }

    private SqlitePersistenceService open(boolean compliance) throws Exception {
        return open(compliance, false, 180 * DAY_MS, tempDir.resolve("audit_trail.log"));
    }

    private void writeAndClose(String... actions) throws Exception {
        for (int i = 0; i < actions.length; i++) {
            service.auditLog().record("admin", "127.0.0.1", actions[i],
                    "test-target", "details-" + i);
        }
        service.close();
        service = null;
    }

    @Test
    @DisplayName("合规开启：prev_hash 列写入，链完整性校验通过；启动恢复后仍可校验")
    void chainIsWrittenAndVerifiable() throws Exception {
        service = open(true);
        writeAndClose("A", "B", "C");

        service = open(true);
        List<AuditLogRecord> rows = service.auditLog().recent(10);
        assertEquals(3, rows.size());
        assertTrue(rows.stream().allMatch(r -> r.prevHash() != null),
                "合规开启后新审计记录必须带 prev_hash");
        assertEquals(AuditHashChain.GENESIS, rows.get(2).prevHash(),
                "首条记录（查询按时间倒序时位于末尾）必须从 GENESIS 起链");
        AuditLogService.ChainVerification result = service.auditLog().verifyChain();
        assertTrue(result.intact(), result.message());
        assertEquals(3, result.checked());
    }

    @Test
    @DisplayName("修改任一条审计记录可被链校验发现")
    void modifiedRecordBreaksChain() throws Exception {
        service = open(true);
        writeAndClose("A", "B", "C");
        service = open(true);
        service.storage().executeWrite(connection -> {
            try (var statement = connection.createStatement()) {
                return statement.executeUpdate(
                        "UPDATE audit_logs SET details='tampered' WHERE id=2");
            }
        });
        AuditLogService.ChainVerification result = service.auditLog().verifyChain();
        assertFalse(result.intact(), "修改审计记录必须被检测为链断裂");
        assertEquals(2L, result.brokenRecordId());
    }

    @Test
    @DisplayName("删除中间或尾部审计记录可被链校验发现")
    void deletedRecordBreaksChain() throws Exception {
        service = open(true);
        writeAndClose("A", "B", "C");
        service = open(true);
        service.storage().executeWrite(connection -> {
            try (var statement = connection.createStatement()) {
                return statement.executeUpdate("DELETE FROM audit_logs WHERE id=2");
            }
        });
        assertFalse(service.auditLog().verifyChain().intact(),
                "删除中间记录必须被检测为链断裂");
    }

    @Test
    @DisplayName("删除最后一条审计记录：链尾锚点不一致可被检测")
    void deletingTailRecordBreaksChain() throws Exception {
        service = open(true);
        writeAndClose("A", "B", "C");
        service = open(true);
        service.storage().executeWrite(connection -> {
            try (var statement = connection.createStatement()) {
                return statement.executeUpdate(
                        "DELETE FROM audit_logs WHERE id=(SELECT MAX(id) FROM audit_logs)");
            }
        });
        assertFalse(service.auditLog().verifyChain().intact(),
                "删除尾条必须通过链尾锚点检测");
    }

    @Test
    @DisplayName("合规开启：clear-query-log 不清 audit_logs")
    void clearQueryLogDoesNotClearAuditWhenCompliant() throws Exception {
        service = open(true);
        writeAndClose("A", "B", "C");
        service = open(true);
        service.clearAuditLogs();
        assertEquals(3, service.auditCount(), "合规开启时普通清除保存数据不得清 audit_logs");
    }

    @Test
    @DisplayName("高危审计清空：保留带审批人/时间/操作人的清空事件，且链校验仍完整")
    void highRiskClearKeepsClearEvent() throws Exception {
        service = open(true);
        writeAndClose("A", "B", "C");
        service = open(true);
        AuditLogService.ClearResult result = service.clearAuditLogsWithApproval(
                "admin", "127.0.0.1", "security-officer", "2026-12-17T10:00:00Z", "季度清理");
        assertTrue(result.cleared());
        assertEquals(3L, result.deleted());
        assertEquals(1L, service.auditCount(), "清空后只保留清空事件自身");
        AuditLogRecord event = service.auditLog().recent(1).get(0);
        assertEquals("AUDIT_LOG_CLEAR", event.action());
        assertEquals("admin", event.username());
        assertTrue(event.details().contains("approver=security-officer"));
        assertTrue(event.details().contains("approvedAt=2026-12-17T10:00:00Z"));
        assertTrue(service.auditLog().verifyChain().intact(), "清空事件必须可作为新链起点");
    }

    @Test
    @DisplayName("高危审计清空：审批人不能与操作人相同")
    void highRiskClearRejectsSelfApproval() throws Exception {
        service = open(true);
        assertThrows(IllegalArgumentException.class, () -> service.clearAuditLogsWithApproval(
                "admin", "127.0.0.1", "admin", null, null));
    }

    @Test
    @DisplayName("合规开启：append-only 文件双写；文件写失败仅 WARN 不影响 SQLite")
    void appendOnlyFileIsWrittenAndFailureDoesNotBreakSqlite() throws Exception {
        Path trail = tempDir.resolve("audit_trail.log");
        service = open(true, false, 180 * DAY_MS, trail);
        service.auditLog().record("admin", "127.0.0.1", "FILE_TEST", "target", "details");
        service.close();
        service = null;
        assertTrue(Files.exists(trail), "合规开启必须生成 append-only 审计文件");
        String content = Files.readString(trail);
        assertTrue(content.contains("FILE_TEST"), "append-only 文件必须包含审计记录");

        // 故意指向不存在的父目录：文件写失败，但 SQLite 审计落库正常
        Path impossible = tempDir.resolve("missing-dir").resolve("audit_trail.log");
        service = open(true, false, 180 * DAY_MS, impossible);
        assertTrue(service.auditLog().record("admin", "127.0.0.1", "FILE_FAIL", "target", ""));
        service.close();
        service = null;
        service = open(true, false, 180 * DAY_MS, impossible);
        assertTrue(service.auditLog().recent(10).stream()
                .anyMatch(r -> "FILE_FAIL".equals(r.action())), "文件失败不得影响 SQLite 审计写入");
    }

    @Test
    @DisplayName("合规关闭：无 prev_hash、无 append-only 文件，clear-query-log 可清 audit_logs")
    void complianceOffRestoresLegacyBehavior() throws Exception {
        Path trail = tempDir.resolve("audit_trail.log");
        service = open(false, false, 180 * DAY_MS, trail);
        writeAndClose("A", "B");
        assertFalse(Files.exists(trail), "合规关闭不得写 append-only 文件");
        service = open(false, false, 180 * DAY_MS, trail);
        assertTrue(service.auditLog().recent(10).stream()
                .allMatch(r -> r.prevHash() == null), "合规关闭不得产生 prev_hash");
        service.clearAuditLogs();
        assertEquals(0, service.auditCount(), "合规关闭时必须回归历史清空行为");
    }

    @Test
    @DisplayName("保留期裁剪后刷新链锚点，不把正常过期删除误报为链断裂")
    void retentionPruneRefreshesChainAnchor() throws Exception {
        service = open(true, false, DAY_MS, tempDir.resolve("audit_trail.log"));
        long now = System.currentTimeMillis();
        service.auditLog().record(new AuditLogRecord(now - 3 * DAY_MS, "admin", "127.0.0.1",
                "OLD", "t", "old"));
        service.auditLog().record(new AuditLogRecord(now - 2 * DAY_MS, "admin", "127.0.0.1",
                "OLD2", "t", "old2"));
        service.auditLog().record(new AuditLogRecord(now - DAY_MS / 2, "admin", "127.0.0.1",
                "FRESH", "t", "fresh"));
        service.close();
        service = null;
        service = open(true, false, DAY_MS, tempDir.resolve("audit_trail.log"));
        Map<String, Object> report = service.cleanupOnce();
        assertEquals(2, report.get("auditLogsDeleted"));
        assertEquals(1, service.auditCount());
        assertTrue(service.auditLog().verifyChain().intact(),
                "正常保留期裁剪后链校验必须保持完整");
    }
}