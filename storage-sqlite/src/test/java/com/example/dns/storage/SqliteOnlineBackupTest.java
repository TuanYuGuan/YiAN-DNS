/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of the Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-16 / P1-12：SQLite 在线备份 + 异地保留 + 恢复演练回归。
 *
 * <p>覆盖：在线备份生成（含 integrity 自校验）、恢复演练 e2e（备份→临时库恢复→
 * 行数对比→生产库完好）、保留份数清理、异地拷贝、审计留痕（P1-8 口径）、
 * 调度启停幂等、<b>合规关闭回归（零文件/零目录/零留痕/演练短路）</b>。</p>
 *
 * <p>红线：恢复演练仅操作临时目录，绝不触碰生产 dbFile；备份走独立连接
 * （VACUUM INTO），不占 SqliteStorage 主连接与 ioLock。</p>
 */
class SqliteOnlineBackupTest {

    @TempDir
    Path tempDir;

    private AtomicBoolean level2;
    private SqlitePersistenceService persistence;

    @BeforeEach
    void setUp() {
        level2 = new AtomicBoolean(true);
    }

    @AfterEach
    void tearDown() {
        if (persistence != null) {
            persistence.close();
            persistence = null;
        }
    }

    private SqlitePersistenceService open() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .complianceEnabledSupplier(level2::get)
                .open();
        return persistence;
    }

    /** 写入 n 条测试审计并刷盘。 */
    private void writeAuditRows(int n) throws Exception {
        for (int i = 0; i < n; i++) {
            persistence.auditLog().record(
                    "tester", "local", "TEST_ACTION", "target-" + i, "details-" + i);
        }
        persistence.auditLog().flushNow();
    }

    /**
     * 读取指定 action 的审计（提交稳定轮询，防 drainLoop poll→writeBatch 竞态：
     * 连续两轮读到相同列表即返回——P1-13 契约「同步可见性由 flushNow/轮询测试处理」）。
     */
    private List<AuditLogRecord> recentAudit(String action) throws Exception {
        List<AuditLogRecord> previous = null;
        long deadline = System.currentTimeMillis() + 2_000L;
        while (true) {
            persistence.auditLog().flushNow();
            List<AuditLogRecord> rows = persistence.auditLog().recent(300).stream()
                    .filter(r -> action.equals(r.action()))
                    .toList();
            if (previous != null && rows.equals(previous)) {
                return rows;
            }
            previous = rows;
            if (System.currentTimeMillis() >= deadline) {
                return rows;
            }
            Thread.sleep(20);
        }
    }

    // ==================== 在线备份生成 ====================

    @Test
    void backupOnceGeneratesVerifiableFile() throws Exception {
        open();
        writeAuditRows(3);
        Path backup = persistence.onlineBackup().backupOnce();
        assertNotNull(backup, "level2=true 必须生成备份");
        assertTrue(Files.isRegularFile(backup), "备份必须是常规文件");
        assertTrue(backup.getFileName().toString()
                        .startsWith(SqliteOnlineBackupService.BACKUP_FILE_PREFIX),
                "命名必须含固定前缀: " + backup.getFileName());
        assertTrue(Files.size(backup) > 0, "备份不得为空");
        assertEquals("backups", backup.getParent().getFileName().toString(),
                "备份目录必须为 dbFile 同级 backups/");
        // backupOnce 内部已做 integrity_check 自校验（失败返回 null 并删除）——
        // 文件存在即代表一致性校验通过；此处再独立复核一次
        String summary = persistence.onlineBackup().restoreDrill(backup);
        assertNotNull(summary, "备份必须可恢复演练");
        assertTrue(summary.contains("Integrity: ok"), summary);
    }

    // ==================== 恢复演练 e2e（不碰生产库） ====================

    @Test
    void restoreDrillValidatesWithoutTouchingProduction() throws Exception {
        open();
        writeAuditRows(5);
        Path backup = persistence.onlineBackup().backupOnce();
        assertNotNull(backup);

        String summary = persistence.onlineBackup().restoreDrill(backup);
        assertNotNull(summary, "演练必须产出校验摘要");
        assertTrue(summary.contains("Integrity: ok"), summary);
        assertTrue(summary.contains("audit=5"),
                "备份内审计行数必须=备份时点的 5: " + summary);

        // 生产 dbFile 完好：演练后继续写入仍成功
        writeAuditRows(1);
        List<AuditLogRecord> rows = recentAudit("TEST_ACTION");
        assertEquals(6, rows.size(), "生产 dbFile 未被演练触碰，写入路径完好");
        // 临时演练目录已清理（无残留）
        try (Stream<Path> leftovers = Files.list(tempDir)) {
            assertFalse(leftovers.anyMatch(p ->
                            p.getFileName().toString().startsWith("yiandns-restore-drill-")),
                    "演练临时目录必须用后即删");
        }
    }

    // ==================== 保留清理 ====================

    @Test
    void pruneKeepsOnlyConfiguredCount() throws Exception {
        open();
        persistence.onlineBackup().setKeepCount(3);
        Path dir = tempDir.resolve(SqliteOnlineBackupService.BACKUP_DIR_NAME);
        Files.createDirectories(dir);
        for (int i = 1; i <= 5; i++) {
            Files.writeString(dir.resolve(
                    "yiandns-backup-20200101-000000-00" + i + ".db"), "old");
        }
        Path fresh = persistence.onlineBackup().backupOnce();
        assertNotNull(fresh);
        assertTrue(Files.isRegularFile(fresh), "最新备份必须保留");
        try (Stream<Path> files = Files.list(dir)) {
            long count = files.filter(p -> p.getFileName().toString()
                    .startsWith(SqliteOnlineBackupService.BACKUP_FILE_PREFIX)).count();
            assertEquals(3, count,
                    "超额旧备份必须清理，仅保留 keepCount=3 份（实测 " + count + "）");
        }
    }

    // ==================== 异地保留 ====================

    @Test
    void offsiteCopyWhenConfigured() throws Exception {
        open();
        Path offsite = tempDir.resolve("offsite-mount");
        persistence.onlineBackup().setOffsiteDirectory(offsite);
        Path backup = persistence.onlineBackup().backupOnce();
        assertNotNull(backup);
        Path copied = offsite.resolve(backup.getFileName().toString());
        assertTrue(Files.isRegularFile(copied), "异地目录必须有同名拷贝");
        assertEquals(Files.size(backup), Files.size(copied), "异地拷贝必须字节等长");
    }

    // ==================== 审计留痕（P1-8 口径） ====================

    @Test
    void backupWritesAuditTrail() throws Exception {
        open();
        Path backup = persistence.onlineBackup().backupOnce();
        assertNotNull(backup);
        List<AuditLogRecord> rows =
                recentAudit(SqliteOnlineBackupService.BACKUP_ACTION);
        assertEquals(1, rows.size(), "备份必须留一条审计痕");
        AuditLogRecord row = rows.get(0);
        assertEquals("system", row.username(), "操作者必须为系统标识（不伪造登录账号）");
        assertTrue(row.target().startsWith("yiandns-backup-"), row.target());
        assertTrue(row.details().contains("SizeBytes"), row.details());
        assertTrue(row.details().contains("Integrity: ok"), row.details());
        assertFalse(row.details().contains("tester"),
                "备份留痕不得泄漏库内数据内容（脱敏）");
    }

    @Test
    void restoreDrillWritesAuditTrail() throws Exception {
        open();
        writeAuditRows(2);
        Path backup = persistence.onlineBackup().backupOnce();
        assertNotNull(backup);
        assertNotNull(persistence.onlineBackup().restoreDrill(backup));
        List<AuditLogRecord> rows =
                recentAudit(SqliteOnlineBackupService.RESTORE_DRILL_ACTION);
        assertEquals(1, rows.size(), "恢复演练必须留审计痕");
        assertTrue(rows.get(0).details().contains("Integrity: ok"),
                rows.get(0).details());
    }

    // ==================== 调度生命周期 ====================

    @Test
    void schedulerLifecycleIdempotent() throws Exception {
        SqlitePersistenceService p = open();
        SqliteOnlineBackupService svc = p.onlineBackup();
        svc.start();   // 构造已 start：再调必须幂等
        svc.start();
        svc.close();   // close 幂等
        svc.close();
        // close 仅停调度线程，手动入口不受影响（level2=true）
        assertNotNull(svc.backupOnce(), "close 后手动备份入口仍可用");
    }

    // ==================== 合规关闭回归（全局约束） ====================

    @Test
    void disabledStateNoBackupNoTrace() throws Exception {
        level2.set(false);
        open();
        SqliteOnlineBackupService svc = persistence.onlineBackup();

        assertNull(svc.backupOnce(), "关闭态 backupOnce 必须返回 null");
        assertFalse(Files.exists(tempDir.resolve(
                        SqliteOnlineBackupService.BACKUP_DIR_NAME)),
                "关闭态不得创建备份目录（零文件系统痕迹）");
        assertEquals(0, recentAudit(SqliteOnlineBackupService.BACKUP_ACTION).size(),
                "关闭态零审计留痕");

        assertNull(svc.restoreDrill(tempDir.resolve("any.db")),
                "关闭态恢复演练必须短路返回 null");
        assertEquals(0, recentAudit(SqliteOnlineBackupService.RESTORE_DRILL_ACTION).size(),
                "关闭态演练零留痕");

        // 热开后恢复能力（调度线程常驻短路模式的等价验证）
        level2.set(true);
        Path backup = svc.backupOnce();
        assertNotNull(backup, "热开合规后备份能力必须恢复");
        assertEquals(1, recentAudit(SqliteOnlineBackupService.BACKUP_ACTION).size());
    }

    // ==================== 加密接口预留（P1-16 裁决落地） ====================

    @Test
    void encryptionInterfaceReservedFailsClosed() throws Exception {
        open();
        SqliteOnlineBackupService svc = persistence.onlineBackup();
        // 裁决：预留配置接口，实现待客户选择——true 时 fail-closed，绝不静默明文
        svc.setBackupEncrypted(true);
        assertNull(svc.backupOnce(), "加密开关 true（待实现）必须 fail-closed 拒绝出备份");
        assertFalse(Files.exists(tempDir.resolve(
                        SqliteOnlineBackupService.BACKUP_DIR_NAME)),
                "fail-closed 不得产生任何备份文件或目录");
        assertEquals(0, recentAudit(SqliteOnlineBackupService.BACKUP_ACTION).size(),
                "fail-closed 零留痕");
        // 恢复 false（明文现状默认）后能力可用
        svc.setBackupEncrypted(false);
        Path backup = svc.backupOnce();
        assertNotNull(backup, "开关回 false 后备份能力必须恢复");
        assertEquals(1, recentAudit(SqliteOnlineBackupService.BACKUP_ACTION).size());
    }
}