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

import com.example.dns.logging.QueryLogService;

import java.io.IOException;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * SQLite 持久化总门面：一行 {@code builder().open()} 完成
 * 连接/建表 → 解析日志 store → 操作日志刷盘服务 → 统计快照任务 → 保留期清理任务 → ShutdownHook。
 * <p>
 * 三条数据通道与热路径关系：
 * <ul>
 *   <li><b>解析日志</b>：querylog-writer 后台虚拟线程攒批 → {@link SqliteQueryLogStore}
 *       批量事务落盘 + 按 {@code queryLogRetentionMillis} purge；DNS 查询线程零触碰；</li>
 *   <li><b>统计数据</b>：{@code statsCollector}（由 dns-proxy 以内存 LongAdder 快照提供）
 *       每 {@code statsIntervalMillis}（默认 5 秒）被后台虚拟线程读取一次，
 *       UPSERT 进 statistics 表——热路径只加内存计数器；</li>
 *   <li><b>操作日志</b>：管理面线程 {@code offer} 进有界队列，
 *       {@link AuditLogService} 后台线程批量落盘。</li>
 * </ul>
 * 雷区覆盖：
 * <ul>
 *   <li>并发写：全部写经由 {@link SqliteStorage} 的 ReentrantLock+事务串行化（单连接）；</li>
 *   <li>丢数据：{@link #close()} 与进程 {@code ShutdownHook} 均按
 *       queryLog drain → audit drain → 最终统计快照 → 断连 的顺序排空；</li>
 *   <li>空间回收：{@link #cleanupOnce()} 每小时执行（三表各自 DELETE + incremental_vacuum）。</li>
 * </ul>
 */
public final class SqlitePersistenceService implements AutoCloseable {

    /** 统计表指标键：普通计数器（后接限定名，如 {@code counter:dns.protocol{DOT}}）。 */
    public static final String KEY_COUNTER_PREFIX = "counter:";
    /** 统计表指标键：启动至今解析失败累计（PerformanceMetrics.lifetimeFailures）。 */
    public static final String KEY_LIFETIME_FAILURES = "lifetime.failures";
    /** 统计表指标键：启动至今峰值的 60 秒窗口计数（SlidingQpsWindow.lifetimePeakCount）。 */
    public static final String KEY_LIFETIME_PEAK_COUNT = "lifetime.peakCount";

    /** 统计快照刷盘周期（毫秒）。 */
    public static final long DEFAULT_STATS_INTERVAL_MS = 5_000L;
    /** 保留期清理周期（毫秒，每小时一次）。 */
    public static final long DEFAULT_CLEANUP_INTERVAL_MS = 3_600_000L;
    /**
     * metrics_hourly_traffic 保留（毫秒）= 14 天：
     * 在线学习需要「7 天样本 + 7 天同时段特征回看」，取覆盖两倍的窗口。
     */
    public static final long METRICS_HOURLY_RETENTION_MS = 14L * 24 * 3_600_000L;
    /** metrics_prediction 保留（毫秒）= 30 天：下一期前端画图窗口。 */
    public static final long METRICS_PREDICTION_RETENTION_MS = 30L * 24 * 3_600_000L;
    /** ShutdownHook 让位时长：dns-proxy 主钩子先行完成有序 close 的等待窗口。 */
    private static final long SHUTDOWN_YIELD_MS = 1_500L;

    private final SqliteStorage storage;
    private final StatisticsDao statisticsDao;
    private final QueryLogDao queryLogDao;
    private final QueryHourDao queryHourDao;
    private final QueryHourAggregator queryHour;
    private final AuditLogDao auditLogDao;
    private final ErrorLogDao errorLogDao;
    private final RuntimeLogDao runtimeLogDao;
    private final SlowLogDao slowLogDao;
    private final UnifiedLogDao unifiedLogDao;
    private final MetricsPredictDao metricsPredictDao;
    private final AuditLogService auditLog;
    private final ErrorLogService errorLog;
    private final RuntimeLogService runtimeLog;
    private final SlowLogService slowLog;
    private final SldMinuteDao sldMinuteDao;
    private final SldMinuteAggregator sldMinute;
    private final AiDgaLogDao aiDgaLogDao;
    private final AiDgaLogService aiDgaLog;
    private final UnifiedLogService unifiedLog;
    private final LogRuntimeSettings logSettings;
    private final SqliteQueryLogStore queryLogStore;
    private final UserStoreService userStore;
    /** P1-16/P1-12 在线备份服务（复用 complianceEnabledSupplier，零新配置）。 */
    private final SqliteOnlineBackupService onlineBackup;

    private final long statisticsRetentionMillis;
    private final long queryLogRetentionMillis;
    private final long auditLogRetentionMillis;
    /** 访问日志留存动态供应器（合规开关切换后无需重启；null 时回退固定值）。 */
    private final LongSupplier queryLogRetentionMillisSupplier;
    /** 审计留存动态供应器（合规开关切换后无需重启；null 时回退固定值）。 */
    private final LongSupplier auditLogRetentionMillisSupplier;
    private final boolean cleanupOnStartup;
    private final int errorLogMaxRows;
    private final int slowLogMaxRows;
    private final Supplier<Map<String, Double>> statsCollector;
    private final Consumer<Map<String, Double>> statsRestorer;

    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final AtomicLong statsErrors = new AtomicLong();
    private final Thread statsLoop;
    private final Thread cleanerLoop;
    private final Thread sldMinuteBackfillThread;
    private final Thread queryHourBackfillThread;
    private final Thread shutdownHook;
    private volatile QueryLogService attachedQueryLog;

    private SqlitePersistenceService(Builder builder) throws IOException, SQLException {
        this.storage = SqliteStorage.open(builder.dbFile);
        this.statisticsDao = new StatisticsDao();
        this.queryHourDao = new QueryHourDao();
        this.queryHour = new QueryHourAggregator(storage, queryHourDao);
        this.queryLogDao = new QueryLogDao(queryHour);
        this.auditLogDao = new AuditLogDao();
        this.errorLogDao = new ErrorLogDao();
        this.runtimeLogDao = new RuntimeLogDao();
        this.slowLogDao = new SlowLogDao();
        this.sldMinuteDao = new SldMinuteDao();
        this.sldMinute = new SldMinuteAggregator(storage, sldMinuteDao,
                new TokenBucket(builder.sldMinuteTokenCapacity,
                        builder.sldMinuteTokenRatePerSecond));
        this.aiDgaLogDao = new AiDgaLogDao(sldMinute);
        this.unifiedLogDao = new UnifiedLogDao();
        this.metricsPredictDao = new MetricsPredictDao();
        this.statisticsRetentionMillis = builder.statisticsRetentionMillis;
        this.queryLogRetentionMillis = builder.queryLogRetentionMillis;
        this.auditLogRetentionMillis = builder.auditLogRetentionMillis;
        this.queryLogRetentionMillisSupplier = builder.queryLogRetentionMillisSupplier;
        this.auditLogRetentionMillisSupplier = builder.auditLogRetentionMillisSupplier;
        this.cleanupOnStartup = builder.cleanupOnStartup;
        this.errorLogMaxRows = builder.errorLogMaxRows;
        this.slowLogMaxRows = builder.slowLogMaxRows;
        this.statsCollector = builder.statsCollector;
        this.statsRestorer = builder.statsRestorer;
        this.logSettings = new LogRuntimeSettings(resolveLogSettingsFile(builder));
        this.queryLogStore = new SqliteQueryLogStore(storage, queryLogDao, queryHour,
                queryLogRetentionMillis, queryLogRetentionMillisSupplier);
        this.userStore = new UserStoreService(storage, new SysUserDao(), new SysTokenDao(),
                new SysUserPermissionDao());

        // 审计 VIP 通道：丢弃回调由装配方注入（dns-proxy 桥接到 metrics 指标
        // dns.audit.dropped_total），保证审计丢弃可感知、可告警（等保合规红线）；
        // 队列满时的降级落盘文件默认为数据库同目录 audit_fallback.log（绝不丢审计）
        this.auditLog = new AuditLogService(storage, auditLogDao,
                AuditLogService.DEFAULT_QUEUE_CAPACITY, builder.auditDropListener,
                resolveAuditFallbackFile(builder), builder.complianceEnabledSupplier,
                builder.loggingConfigSupplier, resolveAuditTrailFile(builder));
        this.errorLog = new ErrorLogService(storage, errorLogDao, logSettings,
                builder.errorLogQueueCapacity);
        this.runtimeLog = new RuntimeLogService(storage, runtimeLogDao,
                builder.runtimeLogQueueCapacity);
        this.slowLog = new SlowLogService(storage, slowLogDao, logSettings,
                builder.slowLogQueueCapacity);
        this.aiDgaLog = new AiDgaLogService(storage, aiDgaLogDao,
                AiDgaLogService.DEFAULT_QUEUE_CAPACITY);
        this.unifiedLog = new UnifiedLogService(storage, unifiedLogDao);
        // P1-16/P1-12 在线备份：复用既有 complianceEnabledSupplier（动态读
        // compliance.level2Enabled，零新配置键）；调度线程常驻、每轮首行短路
        // （P1-13 同构，热开即恢复）；close 顺序在 auditLog.close() 之前，
        // 保证备份留痕通道可用。
        this.onlineBackup = new SqliteOnlineBackupService(builder.dbFile,
                builder.complianceEnabledSupplier, this.auditLog);
        this.onlineBackup.start();
        this.statsLoop = statsCollector == null ? null
                : Thread.ofVirtual().name("sqlite-stats-flusher").start(this::statsLoopBody);
        this.cleanerLoop = Thread.ofVirtual().name("sqlite-retention-cleaner")
                .start(this::cleanerLoopBody);
        this.sldMinuteBackfillThread = builder.sldMinuteBackfillOnStartup
                ? Thread.ofVirtual().name("sqlite-sld-minute-backfill")
                        .start(this::backfillSldMinuteQuietly)
                : null;
        this.queryHourBackfillThread = builder.queryHourBackfillOnStartup
                ? Thread.ofVirtual().name("sqlite-query-hour-backfill")
                        .start(this::backfillQueryHourQuietly)
                : null;
        this.shutdownHook = new Thread(this::shutdownHookBody, "sqlite-storage-shutdown");
        Runtime.getRuntime().addShutdownHook(shutdownHook);
    }

    /**
     * 日志运行时设置文件默认为数据库同目录的 {@code log-settings.properties}。
     * 独立文件而非写入 config.yaml：阈值调整只改 AtomicReference + 一个属性文件，
     * 不触发配置监听器、不重启任何组件。
     */
    private static Path resolveLogSettingsFile(Builder builder) {
        if (builder.logSettingsFile != null) {
            return builder.logSettingsFile;
        }
        Path parent = builder.dbFile.toAbsolutePath().getParent();
        return parent == null
                ? Path.of("log-settings.properties")
                : parent.resolve("log-settings.properties");
    }

    /**
     * 审计降级落盘文件默认为数据库同目录的 {@code audit_fallback.log}
     * （等保绝对底线：VIP 队列满时条目降级追加写入该文件，绝不丢弃，
     * 恢复后由后台自动捞回落库）。测试显式禁用时返回 null
     * （还原「队列满即丢弃」旧语义，用于验证告警与指标链路）。
     */
    private static Path resolveAuditFallbackFile(Builder builder) {
        if (builder.auditFallbackDisabled) {
            return null;
        }
        Path parent = builder.dbFile.toAbsolutePath().getParent();
        return parent == null
                ? Path.of("audit_fallback.log")
                : parent.resolve("audit_fallback.log");
    }

    /**
     * 审计 append-only 留痕文件：默认与 SQLite 数据库同目录的
     * {@code audit_trail.log}；仅在合规开启时写入。
     */
    private static Path resolveAuditTrailFile(Builder builder) {
        if (builder.auditTrailFile != null) {
            return builder.auditTrailFile;
        }
        Path parent = builder.dbFile.toAbsolutePath().getParent();
        return parent == null ? Path.of("audit_trail.log") : parent.resolve("audit_trail.log");
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * 重启恢复：读取 statistics 表全部累计值交给 {@code statsRestorer}（dns-proxy 用它
     * seed 回内存计数器；峰值按 max seed 不会回退）。
     *
     * @return 恢复的行数；未配置 restorer 时返回已持久化行数但不回调
     * @throws SQLException 读取失败
     */
    public int restoreStatistics() throws SQLException {
        Map<String, Double> snapshot = storage.executeRead(statisticsDao::selectAll);
        if (statsRestorer != null && !snapshot.isEmpty()) {
            statsRestorer.accept(snapshot);
        }
        return snapshot.size();
    }

    /**
     * 按三张表各自保留时长执行一次清理并回收空间。
     *
     * @return 各表删除行数与回收方式（供日志/测试断言）
     * @throws SQLException SQL 失败
     */
    public Map<String, Object> cleanupOnce() throws SQLException {
        long now = System.currentTimeMillis();
        // 访问日志阈值每次清理时读取：合规开关切换无需重启，下一次清理即按新阈值执行
        //（仅阈值来源变化，DELETE 语句与每小时清理频率保持不变）。
        long logCutoff = now - effectiveQueryLogRetentionMillis();
        // 审计阈值每次清理时读取：合规开关切换无需重启，下一次清理即按新阈值执行
        //（仅阈值来源变化，DELETE 语句与每小时清理频率保持不变）。
        long auditCutoff = now - effectiveAuditLogRetentionMillis();
        int queryDeleted = storage.executeWrite(
                connection -> queryLogDao.deleteBefore(connection, logCutoff));
        // P0-5：审计保留期裁剪后同步刷新链锚点，避免正常过期删除被误判为链断裂。
        // DELETE 语句与每小时清理频率保持 P0-4 不变。
        int auditDeleted = auditLog.pruneBefore(auditCutoff);
        int statsDeleted = storage.executeWrite(
                connection -> statisticsDao.deleteBefore(connection, now - statisticsRetentionMillis));
        // 三类扩展日志沿用「解析日志保留时长」作为时间清理口径
        int errorDeleted = storage.executeWrite(
                connection -> errorLogDao.deleteBefore(connection, logCutoff));
        int runtimeDeleted = storage.executeWrite(
                connection -> runtimeLogDao.deleteBefore(connection, logCutoff));
        int slowDeleted = storage.executeWrite(
                connection -> slowLogDao.deleteBefore(connection, logCutoff));
        // AI 疑似 DGA 威胁日志同样沿用「解析日志保留时长」作为时间清理口径（与解析/审计一致）
        int aiDgaDeleted = storage.executeWrite(
                connection -> aiDgaLogDao.deleteBefore(connection, logCutoff));
        // 分钟桶物化表同样沿用「解析日志保留时长」（默认 7d）滚动清理
        int sldMinuteDeleted = sldMinute.deleteBefore(logCutoff);
        // 客户端 IP 小时桶沿用「解析日志保留时长」（默认 7d）滚动清理
        int queryHourDeleted = queryHour.deleteBefore(logCutoff);
        // 行数硬上限：防止死循环报错/慢查询在保留期内就撑爆磁盘
        int errorTrimmed = storage.executeWrite(
                connection -> errorLogDao.trimToMaxRows(connection, errorLogMaxRows));
        int slowTrimmed = storage.executeWrite(
                connection -> slowLogDao.trimToMaxRows(connection, slowLogMaxRows));
        // MLP 预测两表纳入同一轮清理：小时流量按 14 天窗口、预测行按 30 天画图窗口
        long metricsHourlyCutoff = now - METRICS_HOURLY_RETENTION_MS;
        long metricsPredictionCutoff = now - METRICS_PREDICTION_RETENTION_MS;
        int metricsHourlyDeleted = storage.executeWrite(
                connection -> metricsPredictDao.deleteHourTrafficBefore(
                        connection, metricsHourlyCutoff));
        int metricsPredictionsDeleted = storage.executeWrite(
                connection -> metricsPredictDao.deletePredictionsBefore(
                        connection, metricsPredictionCutoff));
        String vacuumMode = storage.vacuumOrIncremental();
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("queryLogsDeleted", queryDeleted);
        report.put("auditLogsDeleted", auditDeleted);
        report.put("statisticsDeleted", statsDeleted);
        report.put("errorLogsDeleted", errorDeleted);
        report.put("runtimeLogsDeleted", runtimeDeleted);
        report.put("slowLogsDeleted", slowDeleted);
        report.put("aiDgaLogsDeleted", aiDgaDeleted);
        report.put("sldMinuteDeleted", sldMinuteDeleted);
        report.put("queryHourDeleted", queryHourDeleted);
        report.put("errorLogsTrimmed", errorTrimmed);
        report.put("slowLogsTrimmed", slowTrimmed);
        report.put("metricsHourlyTrafficDeleted", metricsHourlyDeleted);
        report.put("metricsPredictionsDeleted", metricsPredictionsDeleted);
        report.put("vacuum", vacuumMode);
        return report;
    }

    /** 立即把当前统计快照刷入 SQLite（测试/退出前排空用）。 */
    public void flushStatisticsNow() {
        writeStatsSnapshot();
    }

    /** 清空 statistics 表（管理端"清除统计数据"联动，避免旧累计值重启后再混入）。 */
    public void clearStatistics() throws SQLException {
        storage.executeWrite(statisticsDao::clear);
    }

    /**
     * 绑定/替换合规开关供应器（Web 管理面可在启动时对齐当前配置快照，避免嵌入装配漏传）。
     */
    public void setComplianceEnabledSupplier(BooleanSupplier supplier) {
        auditLog.setComplianceEnabledSupplier(supplier);
    }

    /**
     * 清空操作日志（audit_logs 表 + 内存待落盘队列），管理端「清除保存数据」联动——
     * 与 query_logs 一并清除，使三张 SQLite 表都有明确的用户清理入口。
     * 合规开启时由 {@link AuditLogService} 拦截，不删除 audit_logs。
     *
     * @throws SQLException 删除失败
     */
    public void clearAuditLogs() throws SQLException {
        auditLog.clearAll();
    }

    /**
     * 等保二级审计高危清空（独立入口）：先写清空事件再删除其余审计记录，
     * 清空事件自身保留并写入哈希链/append-only 文件。
     *
     * @param operator     操作人
     * @param clientIp     操作 IP
     * @param approver     审批人（必须与操作人不同）
     * @param approvalTime 审批时间
     * @param reason       清空原因
     * @return 清空结果
     * @throws SQLException 删除失败
     */
    public AuditLogService.ClearResult clearAuditLogsWithApproval(String operator, String clientIp,
                                                                  String approver,
                                                                  String approvalTime,
                                                                  String reason)
            throws SQLException {
        return auditLog.clearWithAudit(operator, clientIp, approver, approvalTime, reason);
    }

    /**
     * 清空综合日志四表（错误/运行/慢/AI 疑似威胁），管理端「清除保存数据」联动：
     * 每表各自丢弃待落盘队列 + DELETE 整表（writeGuard 互斥，模式同
     * {@link #clearAuditLogs()}）。四表否则只能等每小时保留期清理与行数上限，
     * 用户无任何手动入口（v1.1.5-Beta2「AI 疑似威胁清不掉」根因修复）。
     *
     * @throws SQLException 任一表删除失败（调用方转 500 提示）
     */
    public void clearUnifiedLogs() throws SQLException {
        errorLog.clearAll();
        runtimeLog.clearAll();
        slowLog.clearAll();
        aiDgaLog.clearAll();
        // 物化分钟桶同步清空，避免「清除保存数据」后旧 Top5 仍残留
        sldMinute.clear();
    }

    /** 解析日志 SQLite store（v1.1.0-Beta3 起为 QueryLogService 的唯一持久化通道）。 */
    public SqliteQueryLogStore queryLogStore() {
        return queryLogStore;
    }


    // ================= 流量看板只读聚合（GET /api/v1/stats 与预测历史） =================

    /**
     * 时间窗内请求量最高的客户端 IP 榜（流量看板 Top5；query_logs 强制带时间约束）。
     *
     * @param sinceEpochMs 窗口起点（含，epoch 毫秒）
     * @param limit        条数上限
     * @return 按命中数降序的 IP 榜
     * @throws SQLException 聚合失败
     */
    public List<QueryLogDao.ClientHit> topClientIps(long sinceEpochMs, int limit)
            throws SQLException {
        // 只读 qlog_hour 小时桶做 SUM（时间积分），绝不扫 query_logs 明细
        return queryHour.topClientIps(sinceEpochMs, limit);
    }

    /**
     * 整点对齐的封口小时流量（流量看板 24h 真实解析量柱）。
     *
     * @param fromBucketMillisInclusive 起始整点毫秒（含）
     * @return 整点毫秒 → 解析次数（升序）
     * @throws SQLException 查询失败
     */
    public Map<Long, Long> loadHourTrafficSince(long fromBucketMillisInclusive)
            throws SQLException {
        return storage.executeRead(connection ->
                metricsPredictDao.loadHourTrafficSince(connection, fromBucketMillisInclusive));
    }

    /**
     * 目标小时 ≥ 下界的预测历史（同目标取最新一条，供看板对比图折线）。
     *
     * @param sinceTargetBucketMillis 目标小时下界（含，整点 epoch 毫秒）
     * @return 按目标小时倒序的预测行
     * @throws SQLException 查询失败
     */
    public List<MetricsPredictDao.PredictionRow> recentPredictions(long sinceTargetBucketMillis)
            throws SQLException {
        return storage.executeRead(connection ->
                metricsPredictDao.recentPredictions(connection, sinceTargetBucketMillis, 24));
    }

    /** 操作日志异步刷盘服务。 */
    public AuditLogService auditLog() {
        return auditLog;
    }

    /** P1-16/P1-12：在线备份服务访问口（测试/运维直调；生产由后台调度驱动）。 */
    public SqliteOnlineBackupService onlineBackup() {
        return onlineBackup;
    }

    /** 用户与 API Token 存储门面（多用户体系 RBAC）。 */
    public UserStoreService userStore() {
        return userStore;
    }

    /** 错误日志异步刷盘服务（阈值由 {@link #logSettings()} 动态控制）。 */
    public ErrorLogService errorLog() {
        return errorLog;
    }

    /** 运行日志异步刷盘服务。 */
    public RuntimeLogService runtimeLog() {
        return runtimeLog;
    }

    /** 慢日志异步刷盘服务（阈值由 {@link #logSettings()} 动态控制）。 */
    public SlowLogService slowLog() {
        return slowLog;
    }

    /** AI 疑似 DGA 威胁日志异步刷盘服务（观察模式，绝不拦截）。 */
    public AiDgaLogService aiDgaLog() {
        return aiDgaLog;
    }

    /**
     * AI 疑似威胁 Top5 聚合器（只读 {@code sld_minute} 分钟桶做 SUM，绝不扫明细）。
     *
     * @return 分钟桶聚合器
     */
    public SldMinuteAggregator sldMinute() {
        return sldMinute;
    }

    /**
     * 流量看板客户端 IP 排行聚合器（只读 {@code qlog_hour} 小时桶 SUM，绝不扫明细）。
     *
     * @return IP 小时桶聚合器
     */
    public QueryHourAggregator queryHour() {
        return queryHour;
    }

    /**
     * 同步触发一次 query_logs 历史明细回填到 IP 小时桶（测试/运维入口；幂等覆盖）。
     *
     * @throws SQLException 回填失败
     */
    public void backfillQueryHourNow() throws SQLException {
        queryHour.backfill();
    }

    /**
     * 同步触发一次历史明细回填到分钟桶（测试/运维入口；幂等覆盖）。
     *
     * @throws SQLException 回填失败
     */
    public void backfillSldMinuteNow() throws SQLException {
        sldMinute.backfill();
    }

    /**
     * 统一日志视图只读查询服务（ALL 混合分页 = error_logs + slow_logs 聚合，
     * REST 日志看板专用；不聚合 audit/runtime，见 {@link UnifiedLogDao}）。
     */
    public UnifiedLogService unifiedLog() {
        return unifiedLog;
    }

    /** 日志运行时设置（错误等级阈值 / 慢日志耗时阈值）。 */
    public LogRuntimeSettings logSettings() {
        return logSettings;
    }

    /** error_logs 行数硬上限。 */
    public int errorLogMaxRows() {
        return errorLogMaxRows;
    }

    /** slow_logs 行数硬上限。 */
    public int slowLogMaxRows() {
        return slowLogMaxRows;
    }

    /** 底层存储（高级操作/测试）。 */
    public SqliteStorage storage() {
        return storage;
    }

    /** 操作日志计数（测试/诊断）。 */
    public long auditCount() throws SQLException {
        return storage.executeRead(auditLogDao::count);
    }

    /** 解析日志计数（测试/诊断）。 */
    public long queryLogCount() throws SQLException {
        return storage.executeRead(queryLogDao::count);
    }

    /** 统计刷盘累计失败次数（诊断）。 */
    public long statsErrorCount() {
        return statsErrors.get();
    }

    /** 三表保留时长（毫秒）只读访问，供状态接口展示。 */
    public Map<String, Long> retentionMillisSnapshot() {
        Map<String, Long> map = new LinkedHashMap<>();
        map.put("statistics", statisticsRetentionMillis);
        map.put("queryLogs", effectiveQueryLogRetentionMillis());
        map.put("auditLogs", effectiveAuditLogRetentionMillis());
        map.put("aiDgaLogs", effectiveQueryLogRetentionMillis());
        return Map.copyOf(map);
    }

    /**
     * 当前生效的访问日志保留时长（毫秒）：优先动态供应器，异常或非正值回退构造期固定值。
     * 仅被每小时清理任务与状态快照调用，不在 DNS 查询热路径上。
     */
    private long effectiveQueryLogRetentionMillis() {
        LongSupplier supplier = queryLogRetentionMillisSupplier;
        if (supplier == null) {
            return queryLogRetentionMillis;
        }
        try {
            long value = supplier.getAsLong();
            return value > 0 ? value : queryLogRetentionMillis;
        } catch (RuntimeException e) {
            return queryLogRetentionMillis;
        }
    }

    /**
     * 当前生效的审计日志保留时长（毫秒）：优先动态供应器，异常或非正值回退构造期固定值。
     * 仅被每小时清理任务与状态快照调用，不在 DNS 查询热路径上。
     */
    private long effectiveAuditLogRetentionMillis() {
        LongSupplier supplier = auditLogRetentionMillisSupplier;
        if (supplier == null) {
            return auditLogRetentionMillis;
        }
        try {
            long value = supplier.getAsLong();
            return value > 0 ? value : auditLogRetentionMillis;
        } catch (RuntimeException e) {
            return auditLogRetentionMillis;
        }
    }

    /**
     * 挂接查询日志服务：ShutdownHook 独立触发 close() 时先排空 queryLog 写队列，
     * 保证缓冲尾部条目落进 SQLite。
     *
     * @param queryLogService 已装配的查询日志服务（dns-proxy 在创建后调用）
     */
    public void attachQueryLog(QueryLogService queryLogService) {
        this.attachedQueryLog = queryLogService;
    }

    private void statsLoopBody() {
        while (running.get()) {
            try {
                Thread.sleep(statsIntervalMillis());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            if (!running.get()) {
                return;
            }
            writeStatsSnapshot();
        }
    }

    private long statsIntervalMillis() {
        return DEFAULT_STATS_INTERVAL_MS;
    }

    /**
     * 读一次统计快照并批量 UPSERT。
     * 注意：不能用 {@code closed} 做入口守卫——close 序列中"最终统计快照"必须
     * 在释放连接之前完成落盘；连接已关闭后再调用会以 SQLException 形式计入
     * {@link #statsErrorCount()}，不影响正确性。
     */
    private void writeStatsSnapshot() {
        if (statsCollector == null) {
            return;
        }
        try {
            Map<String, Double> values = statsCollector.get();
            if (values != null && !values.isEmpty()) {
                storage.executeWrite(connection ->
                        statisticsDao.bulkUpsert(connection, values, System.currentTimeMillis()));
            }
        } catch (SQLException | RuntimeException e) {
            statsErrors.incrementAndGet();
        }
    }

    private void cleanerLoopBody() {
        // 启动即清一次：上次停机后遗留的过期数据立刻回收。
        // cleanupOnStartup=false 时跳过（测试用于获得确定性，生产默认 true 语义不变）。
        if (cleanupOnStartup) {
            tryCleanup("startup");
        }
        while (running.get()) {
            try {
                Thread.sleep(DEFAULT_CLEANUP_INTERVAL_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            if (!running.get()) {
                return;
            }
            tryCleanup("periodic");
        }
    }

    private void tryCleanup(String reason) {
        try {
            cleanupOnce();
        } catch (SQLException | RuntimeException e) {
            System.err.println("[WARN] SQLite 保留期清理失败（" + reason + "）: " + e.getMessage());
        }
    }

    /**
     * ShutdownHook 主体：先让位 {@value #SHUTDOWN_YIELD_MS} 毫秒——
     * dns-proxy 的主钩子（app::close）会在其中调用本服务 {@link #close()} 完成有序排空；
     * 若主钩子缺位（独立嵌入场景），超时后自行 close() 兜底排空。
     */
    private void shutdownHookBody() {
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS
                .toNanos(SHUTDOWN_YIELD_MS);
        while (!closed.get() && System.nanoTime() < deadline) {
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        if (!closed.get()) {
            close();
        }
    }

    /**
     * 有序关闭（幂等）：
     * queryLog 排空（尾部条目写入 SQLite）→ 操作日志队列排空 → 停统计/清理循环 →
     * 最终统计快照 → 释放 store 攒批缓冲 → 关连接 → 移除钩子。
     */
    @Override
    public synchronized void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        running.set(false);
        QueryLogService queryLog = attachedQueryLog;
        if (queryLog != null) {
            try {
                queryLog.close();
            } catch (RuntimeException ignored) {
            }
        }
        // P1-16：先停备份调度再关审计——备份留痕（DATABASE_BACKUP）依赖审计通道
        onlineBackup.close();
        auditLog.close();
        // 三类扩展日志：停止各自刷盘线程并排空尾部条目（平缓重启不丢数据）
        slowLog.close();
        errorLog.close();
        runtimeLog.close();
        aiDgaLog.close();
        if (statsLoop != null) {
            statsLoop.interrupt();
            joinQuietly(statsLoop);
        }
        if (cleanerLoop != null) {
            cleanerLoop.interrupt();
            joinQuietly(cleanerLoop);
        }
        if (sldMinuteBackfillThread != null) {
            sldMinuteBackfillThread.interrupt();
            joinQuietly(sldMinuteBackfillThread);
        }
        if (queryHourBackfillThread != null) {
            queryHourBackfillThread.interrupt();
            joinQuietly(queryHourBackfillThread);
        }
        writeStatsSnapshot();
        try {
            queryLogStore.close();
        } catch (IOException ignored) {
        }
        storage.close();
        try {
            Runtime.getRuntime().removeShutdownHook(shutdownHook);
        } catch (IllegalStateException ignored) {
            // JVM already shutting down
        }
    }

    /** 启动后台回填一次 query_logs 历史到 IP 小时桶（幂等覆盖）；失败仅 WARN。 */
    private void backfillQueryHourQuietly() {
        try {
            queryHour.backfill();
        } catch (SQLException | RuntimeException e) {
            System.err.println("[WARN] qlog_hour 历史回填失败: " + e.getMessage());
        }
    }

    /** 启动后台回填一次历史明细到分钟桶（幂等覆盖）；失败仅 WARN，不影响服务。 */
    private void backfillSldMinuteQuietly() {
        try {
            sldMinute.backfill();
        } catch (SQLException | RuntimeException e) {
            System.err.println("[WARN] sld_minute 历史回填失败: " + e.getMessage());
        }
    }

    private static void joinQuietly(Thread thread) {
        try {
            thread.join(3_000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** 装配构建器。 */
    public static final class Builder {
        private Path dbFile;
        private Path logSettingsFile;
        private boolean cleanupOnStartup = true;
        private long statisticsRetentionMillis = 30L * 24 * 3_600_000L;
        private long queryLogRetentionMillis = 7L * 24 * 3_600_000L;
        private long auditLogRetentionMillis = 90L * 24 * 3_600_000L;
        private LongSupplier queryLogRetentionMillisSupplier;
        private LongSupplier auditLogRetentionMillisSupplier;
        /** 等保二级合规开关供应器（默认关闭：保持历史行为）。 */
        private BooleanSupplier complianceEnabledSupplier = () -> false;
        /** 日志配置供应器（可选 syslog 转发目标）。 */
        private Supplier<com.example.dns.config.DnsConfig.LoggingConfig> loggingConfigSupplier;
        /** append-only 审计留痕文件（默认数据库同目录 audit_trail.log）。 */
        private Path auditTrailFile;
        private int errorLogQueueCapacity = ErrorLogService.DEFAULT_QUEUE_CAPACITY;
        private int runtimeLogQueueCapacity = RuntimeLogService.DEFAULT_QUEUE_CAPACITY;
        private int slowLogQueueCapacity = SlowLogService.DEFAULT_QUEUE_CAPACITY;
        /** sld_minute 令牌桶容量（默认 5000）。 */
        private long sldMinuteTokenCapacity = TokenBucket.DEFAULT_CAPACITY;
        /** sld_minute 令牌桶令牌生成速率（个/秒，默认 1000）。 */
        private double sldMinuteTokenRatePerSecond = TokenBucket.DEFAULT_REFILL_PER_SECOND;
        /** 启动时是否后台回填历史明细到 sld_minute（默认 true）。 */
        private boolean sldMinuteBackfillOnStartup = true;
        /** 启动时是否后台回填 query_logs 历史到 qlog_hour（默认 true）。 */
        private boolean queryHourBackfillOnStartup = true;
        private int errorLogMaxRows = ErrorLogService.DEFAULT_MAX_ROWS;
        private int slowLogMaxRows = SlowLogService.DEFAULT_MAX_ROWS;
        private Supplier<Map<String, Double>> statsCollector;
        private Consumer<Map<String, Double>> statsRestorer;
        private java.util.function.LongConsumer auditDropListener;
        /** 显式禁用审计降级落盘（仅测试丢弃语义使用；生产必须保持默认启用）。 */
        private boolean auditFallbackDisabled;

        /**
         * 显式禁用审计降级落盘文件：还原「队列满即丢弃」旧语义。
         * <b>仅供测试</b>验证丢弃告警与指标联动链路；生产装配绝不允许禁用
         * （等保 2.0 绝对底线：审计队列满必须降级落盘，不允许丢弃）。
         *
         * @param value true 禁用降级
         * @return this
         */
        public Builder auditFallbackDisabled(boolean value) {
            this.auditFallbackDisabled = value;
            return this;
        }

        /** 数据库文件路径（如 {@code <dataDir>/yiandns.db}），必填。 */
        public Builder dbFile(Path value) {
            this.dbFile = value;
            return this;
        }

        /** statistics 表保留时长（毫秒）。 */
        public Builder statisticsRetentionMillis(long value) {
            this.statisticsRetentionMillis = Math.max(1L, value);
            return this;
        }

        /** query_logs 表保留时长（毫秒）。 */
        public Builder queryLogRetentionMillis(long value) {
            this.queryLogRetentionMillis = Math.max(1L, value);
            return this;
        }

        /**
         * query_logs 表保留时长动态供应器（毫秒）：每次清理时读取当前生效阈值，
         * 支持等保合规开关热切换而无需重启。null（默认）时使用固定值。
         */
        public Builder queryLogRetentionMillisSupplier(LongSupplier value) {
            this.queryLogRetentionMillisSupplier = value;
            return this;
        }

        /** audit_logs 表保留时长（毫秒）；未配置供应器时的固定回退值。 */
        public Builder auditLogRetentionMillis(long value) {
            this.auditLogRetentionMillis = Math.max(1L, value);
            return this;
        }

        /**
         * audit_logs 表保留时长动态供应器（毫秒）：每次清理时读取当前生效阈值，
         * 支持等保合规开关热切换而无需重启。null（默认）时使用固定值。
         */
        public Builder auditLogRetentionMillisSupplier(LongSupplier value) {
            this.auditLogRetentionMillisSupplier = value;
            return this;
        }

        /**
         * 等保二级合规开关供应器：仅在 true 时启用哈希链、append-only 文件双写、
         * syslog 转发与高危审计清空语义。默认 false（回归历史行为）。
         */
        public Builder complianceEnabledSupplier(BooleanSupplier value) {
            this.complianceEnabledSupplier = value == null ? () -> false : value;
            return this;
        }

        /** 日志配置供应器（读取可选的 auditSyslogHost/auditSyslogPort）。 */
        public Builder loggingConfigSupplier(
                Supplier<com.example.dns.config.DnsConfig.LoggingConfig> value) {
            this.loggingConfigSupplier = value;
            return this;
        }

        /** 测试/嵌入场景可指定 append-only 审计留痕文件路径。 */
        public Builder auditTrailFile(Path value) {
            this.auditTrailFile = value;
            return this;
        }

        /**
         * open 时是否立即执行一轮保留期清理（默认 true：回收上次停机遗留过期数据）。
         * 置 false 仅供测试消除「后台启动清理」与「插入过期行后断言删除计数」的调度竞态。
         */
        public Builder cleanupOnStartup(boolean value) {
            this.cleanupOnStartup = value;
            return this;
        }

        /** 日志运行时设置属性文件；默认与数据库同目录的 {@code log-settings.properties}。 */
        public Builder logSettingsFile(Path value) {
            this.logSettingsFile = value;
            return this;
        }

        /** 错误日志有界队列容量（热路径最多占用条数）。 */
        public Builder errorLogQueueCapacity(int value) {
            this.errorLogQueueCapacity = Math.max(64, value);
            return this;
        }

        /** 运行日志有界队列容量。 */
        public Builder runtimeLogQueueCapacity(int value) {
            this.runtimeLogQueueCapacity = Math.max(64, value);
            return this;
        }

        /** 慢日志有界队列容量。 */
        public Builder slowLogQueueCapacity(int value) {
            this.slowLogQueueCapacity = Math.max(64, value);
            return this;
        }

        /**
         * sld_minute 令牌桶容量（可吸收的瞬时突发物化次数）。
         *
         * @param value 容量，非正回退默认 5000
         * @return this
         */
        public Builder sldMinuteTokenCapacity(long value) {
            this.sldMinuteTokenCapacity = value <= 0L ? TokenBucket.DEFAULT_CAPACITY : value;
            return this;
        }

        /**
         * sld_minute 令牌桶令牌生成速率（个/秒）。
         *
         * @param value 速率，负数归零
         * @return this
         */
        public Builder sldMinuteTokenRatePerSecond(double value) {
            this.sldMinuteTokenRatePerSecond = Math.max(0.0d, value);
            return this;
        }

        /**
         * 启动时是否后台回填历史明细到 sld_minute（测试可关以获确定性）。
         *
         * @param value true 启用后台回填
         * @return this
         */
        public Builder sldMinuteBackfillOnStartup(boolean value) {
            this.sldMinuteBackfillOnStartup = value;
            return this;
        }

        /**
         * 启动时是否后台回填 query_logs 历史到 qlog_hour（测试可关以获确定性）。
         *
         * @param value true 启用后台回填
         * @return this
         */
        public Builder queryHourBackfillOnStartup(boolean value) {
            this.queryHourBackfillOnStartup = value;
            return this;
        }

        /**
         * error_logs 行数硬上限（默认 {@value ErrorLogService#DEFAULT_MAX_ROWS}）。
         * 定时清理任务执行，与时间保留共同防止磁盘膨胀。
         */
        public Builder errorLogMaxRows(int value) {
            this.errorLogMaxRows = value <= 0 ? ErrorLogService.DEFAULT_MAX_ROWS : value;
            return this;
        }

        /**
         * slow_logs 行数硬上限（默认 {@value SlowLogService#DEFAULT_MAX_ROWS}）。
         */
        public Builder slowLogMaxRows(int value) {
            this.slowLogMaxRows = value <= 0 ? SlowLogService.DEFAULT_MAX_ROWS : value;
            return this;
        }

        /** 统计快照采集器（返回 指标名→当前累计值）；null 时不启动统计刷盘循环。 */
        public Builder statsCollector(Supplier<Map<String, Double>> value) {
            this.statsCollector = value;
            return this;
        }

        /** 重启恢复回调（把持久化统计 seed 回内存组件）；null 时仅跳过恢复。 */
        public Builder statsRestorer(Consumer<Map<String, Double>> value) {
            this.statsRestorer = value;
            return this;
        }

        /**
         * 审计 VIP 队列丢弃回调：每丢弃一条审计记录调用一次（入参为累计丢弃数）。
         * dns-proxy 装配时桥接到 {@code MetricsRegistry.incrementCounter("dns.audit.dropped_total")}，
         * 使 {@code /api/metrics} 暴露丢弃指标供 Prometheus 告警（等保合规：审计丢弃必须可感知）。
         *
         * @param value 回调（可为 null；回调内异常由 AuditLogService 吞掉，不影响主链路）
         * @return this
         */
        public Builder auditDropListener(java.util.function.LongConsumer value) {
            this.auditDropListener = value;
            return this;
        }

        /**
         * 打开数据库并启动全部后台通道。
         *
         * @return 就绪的持久化服务
         * @throws IOException  文件/目录错误
         * @throws SQLException 连接、PRAGMA 或建表失败
         */
        public SqlitePersistenceService open() throws IOException, SQLException {
            if (dbFile == null) {
                throw new IllegalStateException("dbFile is required");
            }
            return new SqlitePersistenceService(this);
        }
    }
}