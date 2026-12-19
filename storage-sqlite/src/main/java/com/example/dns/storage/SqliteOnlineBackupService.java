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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Comparator;
import java.util.Locale;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;

/**
 * P1-16 / P1-12：SQLite 在线备份 + 异地保留 + 恢复演练（等保「数据备份与恢复」）。
 *
 * <p><b>开关口径（P1 全局约束）</b>：仅 {@code compliance.level2Enabled=true} 生效——
 * {@link #backupOnce()}/{@link #restoreDrill} 首行短路（关闭态不建目录、不生成文件、
 * 不开连接、不留痕，逐字节回归历史）；后台调度线程常驻但每轮短路（P1-13 同构，
 * 热开即恢复）。支持运行期热开关。</p>
 *
 * <p><b>在线备份方式（不阻塞主链路与审计队列）</b>：{@code VACUUM INTO}（sqlite-jdbc
 * 3.45.3 内嵌 SQLite 3.45 ≫ 3.27）在<b>独立短连接</b>上执行——不占用
 * {@link SqliteStorage} 主连接与 {@code ioLock}，审计 VIP 异步队列 flush 零争抢；
 * 源库仅持 SHARED 读事务，{@code journal_mode=WAL} 下读写并行，查询主链路与统计写
 * 不受阻塞。备份耗时 = 本地整库拷贝（毫秒~秒级），全程发生在后台虚拟线程。</p>
 *
 * <p><b>异地保留</b>：备份文件 {@value #BACKUP_FILE_PREFIX}yyyy-MM-dd… 时间戳命名
 * （字典序 = 时间序），保留 {@value #DEFAULT_KEEP_COUNT} 份（超额按名倒序删除）；
 * 可选 {@link #setOffsiteDirectory} 注入异地目录（挂载盘/NFS）——配置后备份完成后
 * 同线程拷贝，未配置则仅本地（运维同步义务见 README）。零第二套配置：参数为
 * 常量单源 + setter 注入。</p>
 *
 * <p><b>恢复演练</b>：{@link #restoreDrill} 把备份恢复到<b>临时目录</b>（绝不触碰生产
 * dbFile），校验 {@code PRAGMA integrity_check} + 核心三表可读行数 + 与源库当前行数
 * 对比，完成后删除临时库；留痕 {@code DATABASE_RESTORE_DRILL}。真实灾难恢复步骤见
 * README（停服务 → 替换 → 启动 → 健康检查）。</p>
 *
 * <p><b>备份文件保护</b>：POSIX 600 尝试设置（Windows 无 POSIX ACL 时依赖目录/卷
 * ACL——如实边界）；<b>加密接口预留</b>（{@link #setBackupEncrypted}，裁决落地：
 * 默认 false=明文，true 时 fail-closed 拒绝出备份，实现待客户裁决后落地，绝不
 * 静默明文）；目录 {@code <dataDir>/backups/} 与 web 静态资源（jar 内 classpath）
 * 天然隔离，文件名固定前缀无用户可控成分。</p>
 *
 * <p><b>审计留痕（P1-8/P1-9 口径）</b>：经 {@link AuditLogService#record} 异步 VIP
 * 链，details 仅含文件名/字节数/耗时/行数——不含库数据内容（脱敏）。</p>
 */
public final class SqliteOnlineBackupService implements AutoCloseable {

    /** 单一来源常量：备份周期（毫秒，默认每日一次）。 */
    public static final long DEFAULT_INTERVAL_MS = 24L * 3_600_000L;
    /** 单一来源常量：本地保留份数（含最新）。 */
    public static final int DEFAULT_KEEP_COUNT = 7;
    /** 备份文件名固定前缀（字典序 = 时间序；无用户可控成分）。 */
    public static final String BACKUP_FILE_PREFIX = "yiandns-backup-";
    /** 备份目录名（与 dbFile 同级，dataDir 内）。 */
    public static final String BACKUP_DIR_NAME = "backups";
    /** 审计动作：在线备份（P1-8 action 命名族）。 */
    public static final String BACKUP_ACTION = "DATABASE_BACKUP";
    /** 审计动作：恢复演练。 */
    public static final String RESTORE_DRILL_ACTION = "DATABASE_RESTORE_DRILL";

    private static final String TIMESTAMP_PATTERN = "yyyyMMdd-HHmmss-SSS";

    private final Path dbFile;
    private final Path backupDir;
    private final BooleanSupplier level2Enabled;
    /** 审计 VIP 通道（可为 null：未启用持久化时仅本地备份不留痕）。 */
    private final AuditLogService auditLog;

    private volatile long intervalMs = DEFAULT_INTERVAL_MS;
    private volatile int keepCount = DEFAULT_KEEP_COUNT;
    /** 异地目录（null=仅本地；setter 注入挂载点，零配置键）。 */
    private volatile Path offsiteDir;
    /** 加密备份开关（裁决落地：接口预留，默认 false=明文；true 时 fail-closed 待实现）。 */
    private volatile boolean encrypted;

    private volatile boolean running;
    private volatile Thread worker;

    public SqliteOnlineBackupService(Path dbFile,
                                     BooleanSupplier level2Enabled,
                                     AuditLogService auditLog) {
        this.dbFile = dbFile.toAbsolutePath().normalize();
        Path parent = this.dbFile.getParent();
        this.backupDir = (parent == null ? Path.of(".") : parent).resolve(BACKUP_DIR_NAME);
        this.level2Enabled = level2Enabled == null ? () -> false : level2Enabled;
        this.auditLog = auditLog;
    }

    // ==================== 可注入参数（测试/装配；常量单源的合法覆盖点） ====================

    public void setIntervalMillis(long intervalMs) {
        this.intervalMs = Math.max(1_000L, intervalMs);
    }

    public void setKeepCount(int keepCount) {
        this.keepCount = Math.max(1, keepCount);
    }

    public void setOffsiteDirectory(Path dir) {
        this.offsiteDir = dir == null ? null : dir.toAbsolutePath().normalize();
    }

    /**
     * 加密备份开关（P1-16 裁决落地：<b>接口预留，实现待客户实际情况裁决后落地</b>）。
     *
     * <p>默认 false=明文备份（现状）；置 true 时 {@link #backupOnce()} <b>fail-closed
     * 拒绝生成备份并 WARN</b>——绝不静默降级为明文输出（安全误导红线）。加密算法与
     * 密钥托管方案确定后，本开关的 true 分支替换为实际加密执行点，接口签名不变。</p>
     */
    public void setBackupEncrypted(boolean encrypted) {
        this.encrypted = encrypted;
    }

    /** 观测（单测）：备份目录（不因关闭态创建）。 */
    Path backupDir() {
        return backupDir;
    }

    // ==================== 后台调度（P1-13 同构） ====================

    /** 启动后台备份线程（幂等）。关闭合规开关不退出线程——backupOnce 每轮短路。 */
    public synchronized void start() {
        if (running) {
            return;
        }
        running = true;
        worker = Thread.ofVirtual().name("sqlite-online-backup", 0).start(() -> {
            while (running) {
                try {
                    Thread.sleep(intervalMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                if (!running) {
                    return;
                }
                try {
                    backupOnce();
                } catch (RuntimeException | Error e) {
                    // 备份失败绝不影响网关：仅告警并进入下一轮
                    System.err.println("[WARN] 在线备份轮次异常: " + e.getClass().getSimpleName());
                }
            }
        });
    }

    @Override
    public void close() {
        running = false;
        Thread current = worker;
        if (current != null) {
            current.interrupt();
            worker = null;
        }
    }

    // ==================== 在线备份 ====================

    /**
     * 生成一次一致性在线备份（后台线程/测试直调）。
     *
     * <p><b>首行门控（P1 全局约束）</b>：合规关闭直接返回 {@code null}——不建目录、
     * 不生成文件、不开连接、不留痕，关闭态与历史逐字节一致。</p>
     *
     * @return 备份文件路径；关闭态或失败返回 {@code null}（失败已 WARN，不上抛）
     */
    public Path backupOnce() {
        if (!level2Enabled.getAsBoolean()) {
            return null;
        }
        if (encrypted) {
            // 加密接口已预留、实现待后续轮：true 分支 fail-closed，绝不静默明文出备份
            System.err.println("[WARN] 备份加密接口已预留但实现待后续轮"
                    + "（setBackupEncrypted=true），fail-closed 拒绝生成备份");
            return null;
        }
        long startNanos = System.nanoTime();
        try {
            Files.createDirectories(backupDir);
            String name = BACKUP_FILE_PREFIX
                    + java.time.LocalDateTime.now().format(
                            java.time.format.DateTimeFormatter.ofPattern(TIMESTAMP_PATTERN))
                    + ".db";
            Path target = backupDir.resolve(name);
            // VACUUM INTO：独立短连接（不占 SqliteStorage 主连接与 ioLock——审计 VIP
            // 队列零争抢）；源库仅持读事务，WAL 下与查询/统计写并行。
            try (Connection conn = openReadOnlyish(dbFile);
                 Statement st = conn.createStatement()) {
                st.execute("VACUUM INTO '" + target.toString().replace("'", "''") + "'");
            }
            // 生成后自校验：备份必须可打开且 integrity_check=ok（坏备份宁可报错也不留存）
            String integrity = pragmaIntegrity(target);
            if (!"ok".equalsIgnoreCase(integrity)) {
                Files.deleteIfExists(target);
                System.err.println("[WARN] 备份完整性校验失败，已删除: " + integrity);
                return null;
            }
            hardenPermissions(target);
            long size = Files.size(target);
            pruneOldBackups();
            copyOffsite(target);
            long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
            audit(BACKUP_ACTION, name,
                    "SizeBytes: " + size + ", ElapsedMs: " + elapsedMs
                            + ", Integrity: ok, Retained: " + keepCount
                            + ", Offsite: " + (offsiteDir != null));
            return target;
        } catch (IOException | SQLException | RuntimeException e) {
            System.err.println("[WARN] 在线备份失败: " + e.getClass().getSimpleName()
                    + " - " + e.getMessage());
            return null;
        }
    }

    // ==================== 恢复演练 ====================

    /**
     * 恢复演练：把备份恢复到<b>临时目录</b>并校验（绝不触碰生产 dbFile）。
     *
     * <p>校验项：{@code PRAGMA integrity_check}=ok、核心三表可读行数、与源库当前
     * 行数对比。临时库用后即删。关闭态首行短路返回 {@code null}。</p>
     *
     * @param backupFile 待演练的备份文件（须存在）
     * @return 校验摘要（含行数对比）；关闭态/失败返回 {@code null}
     */
    public String restoreDrill(Path backupFile) {
        if (!level2Enabled.getAsBoolean()) {
            return null;
        }
        if (backupFile == null || !Files.isRegularFile(backupFile)) {
            return null;
        }
        Path tempDir = null;
        long startNanos = System.nanoTime();
        try {
            tempDir = Files.createTempDirectory("yiandns-restore-drill-");
            Path restored = tempDir.resolve("restored.db");
            Files.copy(backupFile, restored, StandardCopyOption.REPLACE_EXISTING);

            String integrity = pragmaIntegrity(restored);
            if (!"ok".equalsIgnoreCase(integrity)) {
                return null;
            }
            long[] backupRows = coreTableCounts(restored);
            long[] sourceRows = coreTableCounts(dbFile);
            long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
            String summary = String.format(Locale.ROOT,
                    "File: %s, Integrity: ok, BackupRows[stats=%d,audit=%d,query=%d],"
                            + " SourceRows[stats=%d,audit=%d,query=%d], ElapsedMs: %d",
                    backupFile.getFileName(), backupRows[0], backupRows[1], backupRows[2],
                    sourceRows[0], sourceRows[1], sourceRows[2], elapsedMs);
            audit(RESTORE_DRILL_ACTION, backupFile.getFileName().toString(), summary);
            return summary;
        } catch (IOException | SQLException | RuntimeException e) {
            System.err.println("[WARN] 恢复演练失败: " + e.getClass().getSimpleName()
                    + " - " + e.getMessage());
            return null;
        } finally {
            deleteRecursively(tempDir);
        }
    }

    // ==================== 内部工具 ====================

    /** 打开源库连接（WAL 多连接并发读；busy_timeout 兜底）。 */
    private static Connection openReadOnlyish(Path dbFile) throws SQLException {
        Connection conn = DriverManager.getConnection("jdbc:sqlite:" + dbFile);
        try (Statement st = conn.createStatement()) {
            st.execute("PRAGMA busy_timeout=5000");
        }
        return conn;
    }

    private static String pragmaIntegrity(Path dbFile) throws SQLException {
        try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + dbFile);
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("PRAGMA integrity_check")) {
            return rs.next() ? rs.getString(1) : "";
        }
    }

    /** 核心三表行数：statistics / audit_logs / query_logs（缺表按 0，不抛）。 */
    private static long[] coreTableCounts(Path dbFile) throws SQLException {
        long[] counts = new long[3];
        String[] tables = {"statistics", "audit_logs", "query_logs"};
        try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + dbFile)) {
            for (int i = 0; i < tables.length; i++) {
                try (Statement st = conn.createStatement();
                     ResultSet rs = st.executeQuery(
                             "SELECT COUNT(*) FROM " + tables[i])) {
                    if (rs.next()) {
                        counts[i] = rs.getLong(1);
                    }
                } catch (SQLException missingTable) {
                    counts[i] = 0L;   // 表缺失按 0（历史库降级兼容）
                }
            }
        }
        return counts;
    }

    /** POSIX 600：Windows 无 POSIX ACL 时忽略（依赖目录/卷 ACL，README 申报）。 */
    private static void hardenPermissions(Path file) {
        try {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException | IOException | IllegalArgumentException ignored) {
            // 平台不支持或文件系统无 POSIX 语义：如实降级，不阻断备份
        }
    }

    /** 保留份数清理：名称字典序 = 时间序，倒序保留 keepCount，超额删除。 */
    private void pruneOldBackups() {
        try (Stream<Path> files = Files.list(backupDir)) {
            files.filter(p -> p.getFileName().toString().startsWith(BACKUP_FILE_PREFIX))
                    .sorted(Comparator.reverseOrder())
                    .skip(keepCount)
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                            // 单个删除失败不影响其余清理（下轮重试）
                        }
                    });
        } catch (IOException ignored) {
            // 目录遍历失败不阻断备份主流程
        }
    }

    /** 异地拷贝（可选挂载点；同线程同步拷贝，小文件，不碰主链路）。 */
    private void copyOffsite(Path target) throws IOException {
        Path off = offsiteDir;
        if (off == null) {
            return;
        }
        Files.createDirectories(off);
        Files.copy(target, off.resolve(target.getFileName().toString()),
                StandardCopyOption.REPLACE_EXISTING);
    }

    /** 审计留痕（P1-8 口径；details 仅元数据不含量数据内容；通道 null 时静默）。 */
    private void audit(String action, String target, String detailsWith) {
        if (auditLog == null) {
            return;
        }
        try {
            auditLog.record("system", "local", action, target, detailsWith);
        } catch (RuntimeException e) {
            System.err.println("[WARN] 备份审计留痕失败: " + e.getClass().getSimpleName());
        }
    }

    private static void deleteRecursively(Path dir) {
        if (dir == null) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // 临时目录清理失败由系统回收，不影响演练结论
                }
            });
        } catch (IOException ignored) {
            // walk 失败同上
        }
    }
}