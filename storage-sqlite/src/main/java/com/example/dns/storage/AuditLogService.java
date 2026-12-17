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

import com.example.dns.config.DnsConfig;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.function.LongConsumer;
import java.util.function.Supplier;

/**
 * 操作日志（审计日志）异步刷盘服务——<b>审计 VIP 通道</b>：调用线程（管理面请求处理
 * 线程）只做 {@link #record} 的 {@code offer}（O(1) 无阻塞），真正的 SQLite 批量写入
 * 由单条后台虚拟线程完成。
 *
 * <p><b>为什么审计日志绝对不能丢（等保 2.0 / GB/T 22239-2019 红线）：</b>
 * 解析日志（query_logs）丢失只影响观测体验，而审计日志是安全事件的<b>唯一司法留痕</b>——
 * 登录失败、越权探测、DDNS 篡改、Zone 变更一旦被静默丢弃，暴力破解与入侵行为将
 * 完全无迹可查，等保二级「安全审计」条款直接不达标。因此审计通道必须满足：</p>
 * <ul>
 *   <li><b>独立 VIP 队列</b>：与解析日志/错误日志等大流量通道完全隔离
 *       （容量 {@value #DEFAULT_QUEUE_CAPACITY} 的 {@link ArrayBlockingQueue}），
 *       其他通道打满不会挤占审计通道的入队空间；</li>
 *   <li><b>队列满绝不丢弃（等保绝对底线，MiMO 红队 P0 修复）</b>：VIP 队列被打满
 *       （磁盘 IO 长时间停滞等极端场景）时开启<b>同步降级通道</b>——该条审计日志以
 *       追加模式直接写入独立的降级文件 {@code audit_fallback.log}（SQLite 同目录），
 *       宁可轻微阻塞写入线程也绝不允许司法留痕缺失；仅当降级文件也写入失败
 *       （磁盘真故障）才计入丢弃并触发每秒节流的
 *       {@code [ERROR] 审计日志队列已满，发生丢弃！} 告警与
 *       {@code dns.audit.dropped_total} 指标回调；</li>
 *   <li><b>降级文件自动捞取</b>：后台刷盘线程在队列空闲时自动读取降级文件，
 *       把积压条目重新投递回 VIP 队列落库，并清空已消费内容——降级只是中转站，
 *       恢复后审计记录最终归宿仍是 SQLite；进程 {@link #close()} 排空时同样
 *       会把降级文件残余直接落库；</li>
 *   <li><b>写入仍然异步</b>：主查询链路与 API 主线程只做 offer，绝不同步阻塞；</li>
 *   <li>写 SQL 全部集中在一条后台线程 → 天然串行，不存在多线程争抢 {@code SQLITE_BUSY}；</li>
 *   <li>{@link #close()} 与进程 {@code ShutdownHook}（由
 *       {@link SqlitePersistenceService} 统一注册）都会把队列剩余数据排空落盘，
 *       平缓重启不丢数据。</li>
 * </ul>
 */
public final class AuditLogService implements AutoCloseable {

    /**
     * 审计 VIP 队列默认容量（合规改造：从 8192 收敛到 2048——审计事件为管理面低频
     * 操作，2048 已有充足缓冲；更小的队列配合丢弃告警，能在磁盘停滞时更早暴露问题）。
     */
    public static final int DEFAULT_QUEUE_CAPACITY = 2_048;

    /** 单批最大条数：poll 首条后 drainTo 续批。 */
    private static final int BATCH_SIZE = 128;

    /** 丢弃告警节流间隔（毫秒）：同一秒内最多打印一条 ERROR，防止日志刷屏反噬磁盘。 */
    static final long DROP_ALARM_INTERVAL_MS = 1_000L;

    private final SqliteStorage storage;
    private final AuditLogDao dao;
    /** 审计 VIP 有界队列（ArrayBlockingQueue：连续内存、.offer 无锁自旋，满即拒绝）。 */
    private final BlockingQueue<AuditLogRecord> queue;
    /** 批次落盘与整表清理的互斥闸门（防止清理后旧批次回写）。 */
    private final Object writeGuard = new Object();
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final AtomicLong dropped = new AtomicLong();
    /** 上次打印丢弃告警的时间戳（节流闸门）。 */
    private final AtomicLong lastAlarmAtMs = new AtomicLong();
    /**
     * 丢弃回调（可为 null）：每丢弃一条调用一次，由装配方（dns-proxy）桥接到
     * {@code MetricsRegistry.incrementCounter("dns.audit.dropped_total")}。
     * 回调内异常必须吞掉——告警链路故障不得影响审计主链路。
     */
    private final LongConsumer dropListener;
    /**
     * 降级落盘文件（可为 null：显式禁用降级时队列满即丢弃，仅测试使用）。
     * 生产装配为 SQLite 数据库同目录的 {@code audit_fallback.log}。
     */
    private final Path fallbackFile;
    /** 降级文件通道（惰性创建；APPEND 追加写）。所有读写均在 {@link #fallbackLock} 内。 */
    private FileChannel fallbackChannel;
    /** 降级文件读写互斥闸门：调用线程的追加写与后台捞取、close 排空互斥。 */
    private final Object fallbackLock = new Object();
    /** 单次捞取的最大读取字节数（防极端积压文件一次性读爆堆内存）。 */
    private static final int MAX_FALLBACK_READ_BYTES = 4 * 1024 * 1024;
    /** 已降级落盘条数（诊断用）。 */
    private final AtomicLong fallbackCount = new AtomicLong();
    /** 等保二级开关供应器（每次审计写入路径读取，支持热切换）。 */
    private volatile BooleanSupplier complianceEnabled;
    /** 日志配置供应器（仅用于读取可选 syslog 转发目标；可为 null）。 */
    private final Supplier<DnsConfig.LoggingConfig> loggingConfigSupplier;
    /** 独立 append-only 留痕文件（可为 null：测试/未启用时不写文件）。 */
    private final Path auditTrailFile;
    /** append-only 文件告警节流（避免磁盘故障时刷屏）。 */
    private final AtomicLong trailWarnAtMs = new AtomicLong();
    /** syslog 告警节流。 */
    private final AtomicLong syslogWarnAtMs = new AtomicLong();
    /** syslog UDP socket（惰性创建，仅在审计写入线程使用）。 */
    private final Object syslogLock = new Object();
    private DatagramSocket syslogSocket;
    /** 当前链尾哈希/链首锚点（仅在 writeGuard 内读写）。 */
    private String lastHash = AuditHashChain.GENESIS;
    private long firstChainId;
    private String firstChainHash = "";
    /** 当前合规开关下的哈希链是否已激活（关闭后再开启时从 GENESIS 重新起链）。 */
    private boolean chainActive;
    /** 清空代际：用于丢弃清理前已在途的旧批次，防止清空后旧审计回写。 */
    private final AtomicLong clearEpoch = new AtomicLong();
    private final Thread worker;

    AuditLogService(SqliteStorage storage, AuditLogDao dao, int queueCapacity) {
        this(storage, dao, queueCapacity, null, null);
    }

    /**
     * 兼容旧 4 参构造器：不启用降级文件（队列满即丢弃——仅显式测试丢弃语义使用）。
     *
     * @param storage       SQLite 存储门面
     * @param dao           审计日志 DAO
     * @param queueCapacity VIP 队列容量（下限 64）
     * @param dropListener  每丢弃一条审计记录时的回调（入参为累计丢弃数）；可为 null
     */
    AuditLogService(SqliteStorage storage, AuditLogDao dao, int queueCapacity,
                    LongConsumer dropListener) {
        this(storage, dao, queueCapacity, dropListener, null);
    }

    /**
     * 完整构造器（带丢弃回调与降级文件）。
     *
     * @param storage       SQLite 存储门面
     * @param dao           审计日志 DAO
     * @param queueCapacity VIP 队列容量（下限 64）
     * @param dropListener  每丢弃一条审计记录时的回调（入参为累计丢弃数）；可为 null
     * @param fallbackFile  队列满时的降级落盘文件（追加写）；null 禁用降级（仅测试）
     */
    AuditLogService(SqliteStorage storage, AuditLogDao dao, int queueCapacity,
                    LongConsumer dropListener, Path fallbackFile) {
        this(storage, dao, queueCapacity, dropListener, fallbackFile,
                () -> false, null, null);
    }

    /**
     * 完整构造器（P0-5 审计防删改）。
     *
     * @param storage                  SQLite 存储门面
     * @param dao                      审计 DAO
     * @param queueCapacity            VIP 队列容量
     * @param dropListener             丢弃回调（可为 null）
     * @param fallbackFile             队列满降级文件（可为 null）
     * @param complianceEnabled        等保二级开关供应器（null 视为关闭）
     * @param loggingConfigSupplier    日志配置供应器（读取可选 syslog 目标；可为 null）
     * @param auditTrailFile           独立 append-only 留痕文件（可为 null）
     */
    AuditLogService(SqliteStorage storage, AuditLogDao dao, int queueCapacity,
                    LongConsumer dropListener, Path fallbackFile,
                    BooleanSupplier complianceEnabled,
                    Supplier<DnsConfig.LoggingConfig> loggingConfigSupplier,
                    Path auditTrailFile) {
        this.storage = storage;
        this.dao = dao;
        this.queue = new ArrayBlockingQueue<>(Math.max(64, queueCapacity));
        this.dropListener = dropListener;
        this.fallbackFile = fallbackFile;
        this.complianceEnabled = complianceEnabled == null ? () -> false : complianceEnabled;
        this.loggingConfigSupplier = loggingConfigSupplier;
        this.auditTrailFile = auditTrailFile;
        this.chainActive = isComplianceEnabled();
        initChainAnchor();
        if (this.chainActive) {
            verifyChainOnStartup();
        }
        this.worker = Thread.ofVirtual().name("audit-log-writer").start(this::drainLoop);
    }

    /**
     * 替换合规开关供应器（管理面/嵌入装配可在启动后绑定当前配置快照；
     * 生产由 SqlitePersistenceService.Builder 注入，测试可直接调用）。
     */
    public void setComplianceEnabledSupplier(BooleanSupplier supplier) {
        this.complianceEnabled = supplier == null ? () -> false : supplier;
    }

    /** 当前是否处于等保二级合规模式（开关供应器异常时按关闭处理）。 */
    public boolean isComplianceEnabled() {
        try {
            return complianceEnabled.getAsBoolean();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** 初始化链锚点：优先读取 audit_chain_state，缺失时从最后一条链记录推导。 */
    private void initChainAnchor() {
        try {
            AuditLogDao.ChainState state = storage.executeRead(dao::selectChainState);
            if (!state.empty()) {
                this.firstChainId = state.firstId();
                this.firstChainHash = state.firstHash();
                this.lastHash = state.lastHash();
                return;
            }
            AuditLogDao.ChainRow first = storage.executeRead(dao::selectFirstChainRow);
            AuditLogDao.ChainRow last = storage.executeRead(dao::selectLastChainRow);
            if (first != null && last != null) {
                this.firstChainId = first.id();
                this.firstChainHash = AuditHashChain.hash(first.record());
                this.lastHash = AuditHashChain.hash(last.record());
            }
        } catch (SQLException | RuntimeException e) {
            System.err.println("[WARN] 审计哈希链锚点初始化失败（本次从 GENESIS 起链）: "
                    + e.getMessage());
            this.firstChainId = 0L;
            this.firstChainHash = "";
            this.lastHash = AuditHashChain.GENESIS;
        }
    }

    /**
     * 记录一条操作日志（非阻塞），并携带客户端 IP。
     *
     * @param username 操作者（null 归一为 anonymous）
     * @param clientIp 客户端 IP（登录/配置修改等管理面操作）
     * @param action   动作标识，如 LOGIN_SUCCESS / DDNS_UPDATE / ZONE_UPDATE
     * @param target   作用对象
     * @param details  附加信息（超长自动截断）
     * @return true 入队成功；false 队列已满被丢弃（{@link #droppedCount()} 累加并触发告警）
     */
    public boolean record(String username, String clientIp, String action,
                          String target, String details) {
        return record(new AuditLogRecord(System.currentTimeMillis(), username, clientIp,
                action, target, details));
    }

    /**
     * 兼容旧调用：不携带客户端 IP（写入空串）。
     *
     * @param username 操作者
     * @param action   动作标识
     * @param target   作用对象
     * @param details  附加信息
     * @return true 入队成功
     */
    public boolean record(String username, String action, String target, String details) {
        return record(username, "", action, target, details);
    }

    /**
     * 记录已构造好的条目（测试/批量场景）。
     *
     * @param entry 操作日志记录
     * @return true 入队成功 <b>或降级落盘成功</b>（审计条目已被完整保留）；
     *         false 队列满且降级文件写入失败（磁盘故障，触发节流 ERROR 告警与丢弃回调）
     */
    public boolean record(AuditLogRecord entry) {
        if (entry == null || !running.get()) {
            return false;
        }
        if (queue.offer(entry)) {
            return true;
        }
        // 等保绝对底线：队列满绝不丢——同步降级追加写入独立降级文件。
        // 极端异常场景允许轻微阻塞调用线程，司法留痕完整性优先于延迟。
        if (appendFallback(entry)) {
            return true;
        }
        onDropped();
        return false;
    }

    /**
     * 丢弃统一处理：计数 → 指标回调 → 节流 ERROR 告警。
     * <p>
     * 审计日志属于合规证据，静默丢弃等于销毁证据——所以与解析日志通道不同，
     * 这里必须让运维"看得见"：stderr 的 ERROR 供现场排查，
     * {@code dns.audit.dropped_total} 供 Prometheus 阈值告警（&gt;0 即告警）。
     */
    private void onDropped() {
        long total = dropped.incrementAndGet();
        LongConsumer listener = dropListener;
        if (listener != null) {
            try {
                listener.accept(total);
            } catch (RuntimeException ignored) {
                // 告警链路故障不反噬审计主链路
            }
        }
        long now = System.currentTimeMillis();
        long last = lastAlarmAtMs.get();
        if (now - last >= DROP_ALARM_INTERVAL_MS && lastAlarmAtMs.compareAndSet(last, now)) {
            System.err.println("[ERROR] 审计日志队列已满，发生丢弃！累计丢弃=" + total
                    + "（VIP 容量=" + queue.size() + "/" + queue.remainingCapacity()
                    + "，指标 dns.audit.dropped_total 已同步累加，请检查磁盘 IO 与 SQLite 状态）");
        }
    }

    /**
     * 因队列满被丢弃的条数（诊断用，与 {@code dns.audit.dropped_total} 指标同源）。
     * <p>语义变更（降级通道启用后）：仅当<b>降级文件也写入失败</b>（磁盘真故障）
     * 时才累加——队列满本身已由降级落盘兜底，不再构成丢弃。</p>
     */
    public long droppedCount() {
        return dropped.get();
    }

    /** 当前排队待落盘条数。 */
    public int pendingCount() {
        return queue.size();
    }

    /**
     * 同步刷盘（测试/运维诊断/需要立即读后写的场景）：把当前队列条目按批次写入 SQLite。
     * 不改变后台刷盘线程与 writeGuard 的既有串行语义。
     */
    public void flushNow() {
        List<AuditLogRecord> batch = new ArrayList<>();
        synchronized (writeGuard) {
            queue.drainTo(batch);
            writeBatch(batch, clearEpoch.get());
        }
    }

    private void drainLoop() {
        List<AuditLogRecord> batch = new ArrayList<>(BATCH_SIZE);
        while (running.get() || !queue.isEmpty()) {
            try {
                long epoch = clearEpoch.get();
                AuditLogRecord first = queue.poll(200, TimeUnit.MILLISECONDS);
                if (first == null) {
                    // 队列空闲：检查降级文件是否有积压条目需要捞回落库
                    salvageFallback();
                    continue;
                }
                batch.add(first);
                queue.drainTo(batch, BATCH_SIZE - 1);
                writeBatch(batch, epoch);
                batch.clear();
            } catch (InterruptedException e) {
                if (!running.get()) {
                    break;
                }
                Thread.currentThread().interrupt();
                break;
            }
        }
        // 线程退出前兜底排空（覆盖 interrupt 提前跳出 poll 等待的场景）
        queue.drainTo(batch);
        writeBatch(batch, clearEpoch.get());
    }

    private void writeBatch(List<AuditLogRecord> batch) {
        writeBatch(batch, clearEpoch.get());
    }

    /**
     * 批量落盘：合规开启时在写 SQLite 前按批次顺序串起 prev_hash 哈希链；
     * 写库成功后再追加审计留痕文件/转发 syslog（失败只 WARN）。
     * 与 clearAll/clearWithAudit 通过 writeGuard 互斥；清空代际变化时丢弃清空前旧批次。
     */
    private void writeBatch(List<AuditLogRecord> batch, long epoch) {
        if (batch.isEmpty()) {
            return;
        }
        synchronized (writeGuard) {
            if (epoch != clearEpoch.get()) {
                return;
            }
            boolean enabled = isComplianceEnabled();
            List<AuditLogRecord> rowsToInsert = batch;
            List<TrailEntry> trailEntries = List.of();
            String nextLastHash = lastHash;
            if (enabled) {
                // 关闭期间写入的旧记录 prev_hash 为 NULL；再次开启时从关闭前链尾继续，
                // 链校验会跳过关闭期间的 NULL 记录，不把合法操作误判为断裂。
                if (!chainActive) {
                    chainActive = true;
                }
                List<AuditLogRecord> chained = new ArrayList<>(batch.size());
                List<TrailEntry> pendingTrail = new ArrayList<>(batch.size());
                String prev = lastHash;
                for (AuditLogRecord record : batch) {
                    if (record == null) {
                        continue;
                    }
                    AuditLogRecord withPrev = record.withPrevHash(prev);
                    String hash = AuditHashChain.hash(withPrev);
                    AuditLogRecord stored = withPrev.withHash(hash);
                    chained.add(stored);
                    pendingTrail.add(new TrailEntry(stored, hash));
                    prev = hash;
                }
                if (chained.isEmpty()) {
                    return;
                }
                rowsToInsert = chained;
                trailEntries = pendingTrail;
                nextLastHash = prev;
            } else {
                chainActive = false;
            }
            final List<AuditLogRecord> rows = rowsToInsert;
            try {
                storage.executeWrite(connection -> {
                    int inserted = dao.batchInsert(connection, rows);
                    if (enabled) {
                        // 同一事务内刷新链锚点：首尾哈希均由库内实际记录重新计算
                        AuditLogDao.ChainRow first = dao.selectFirstChainRow(connection);
                        AuditLogDao.ChainRow last = dao.selectLastChainRow(connection);
                        if (first != null && last != null) {
                            dao.upsertChainState(connection, first.id(),
                                    AuditHashChain.hash(first.record()),
                                    AuditHashChain.hash(last.record()));
                        }
                    }
                    return inserted;
                });
                if (enabled) {
                    lastHash = nextLastHash;
                    appendAuditTrail(trailEntries);
                    forwardSyslog(trailEntries);
                }
            } catch (SQLException | RuntimeException ignored) {
                // 落盘失败不重试也不炸管理面，行为与查询日志通道一致（丢弃可见由 dropped 统计）
            }
        }
    }

    /**
     * 最近 limit 条操作日志（时间降序），REST 查询端点使用。
     * 注意：读走存储写锁（单连接共享），管理面低频调用无碍。
     *
     * @param limit 条数上限
     * @return 降序记录列表
     * @throws SQLException 查询失败
     */
    public java.util.List<AuditLogRecord> recent(int limit) throws SQLException {
        return storage.executeRead(connection -> dao.recent(connection, limit));
    }

    /**
     * 分页查询操作日志（时间范围 + 关键字 + limit/offset），REST 管理面使用。
     *
     * @param query 查询条件
     * @return 当前页记录
     * @throws SQLException 查询失败
     */
    public java.util.List<AuditLogRecord> query(LogQuery query) throws SQLException {
        return storage.executeRead(connection -> dao.query(connection, query));
    }

    /**
     * 满足条件的操作日志总行数（前端分页 total）。
     *
     * @param query 过滤条件
     * @return 总行数
     * @throws SQLException 查询失败
     */
    public long count(LogQuery query) throws SQLException {
        return storage.executeRead(connection -> dao.countMatching(connection, query));
    }

    /**
     * 清空操作日志：丢弃内存队列中未落盘的条目，并删除 {@code audit_logs} 表全部行
     * （管理端「清除保存数据」联动，使 query_logs / audit_logs / statistics 三张表
     * 均有明确的用户清理入口）。
     * <p>
     * 与后台写线程通过 {@link #writeGuard} 互斥——无论清表与在途批次谁先执行，
     * 清表完成后表内都不会残留旧条目。
     *
     * @throws SQLException 删表失败（调用方转 500 提示）
     */
    public void clearAll() throws SQLException {
        // 等保二级：普通「清除保存数据」不得清除 audit_logs；审计清空必须走
        // clearWithAudit（高危端点 + 二次确认 + 双人审批）。
        if (isComplianceEnabled()) {
            return;
        }
        synchronized (writeGuard) {
            queue.clear();
            clearEpoch.incrementAndGet();
            storage.executeWrite(connection -> {
                int deleted = dao.clear(connection);
                dao.clearChainState(connection);
                return deleted;
            });
            chainActive = false;
            lastHash = AuditHashChain.GENESIS;
            firstChainId = 0L;
            firstChainHash = "";
        }
    }

    /**
     * 等保二级审计高危清空：先写入带审批人/审批时间的清空事件，再删除其余全部审计记录，
     * 清空事件自身不被同一次清空删除；事件本身也进入哈希链与 append-only 文件。
     *
     * <p>仅当 {@code compliance.level2Enabled=true} 时允许调用；审批人不得与操作人相同。
     * 若当前合规关闭，调用方应走历史 clearAll 行为。</p>
     *
     * @param operator     操作人（当前会话用户名）
     * @param clientIp     操作来源 IP
     * @param approver     审批人（双人审批）
     * @param approvalTime 审批时间文本（服务端也会在事件 details 中记录）
     * @param reason       清空原因（可空）
     * @return 清空结果（删除条数 + 保留事件 id）
     * @throws SQLException SQL 失败
     */
    public ClearResult clearWithAudit(String operator, String clientIp, String approver,
                                      String approvalTime, String reason) throws SQLException {
        if (!isComplianceEnabled()) {
            return new ClearResult(false, 0L, 0L, "合规未开启，审计清空未执行");
        }
        String approval = approver == null ? "" : approver.trim();
        if (approval.isEmpty()) {
            throw new IllegalArgumentException("审批人不能为空");
        }
        String actor = operator == null || operator.isBlank() ? "anonymous" : operator.trim();
        if (actor.equalsIgnoreCase(approval)) {
            throw new IllegalArgumentException("审批人不能与操作人相同（必须双人审批）");
        }
        String approvedAt = approvalTime == null || approvalTime.isBlank()
                ? Instant.now().toString() : approvalTime.trim();
        String reasonText = reason == null ? "" : reason.trim();
        synchronized (writeGuard) {
            queue.clear();
            clearEpoch.incrementAndGet();
            if (!chainActive) {
                chainActive = true;
                lastHash = AuditHashChain.GENESIS;
                firstChainId = 0L;
                firstChainHash = "";
            }
            String details = "approver=" + approval + "; approvedAt=" + approvedAt
                    + (reasonText.isEmpty() ? "" : "; reason=" + reasonText);
            // 清空会删除旧的链记录，清空事件作为新链的 GENESIS 起点；
            // 旧链尾哈希写入 details 供审计取证（旧链在 append-only 文件中仍可追溯）。
            if (!AuditHashChain.GENESIS.equals(lastHash)) {
                details += "; previousTailHash=" + lastHash;
            }
            AuditLogRecord clearEventBase = new AuditLogRecord(System.currentTimeMillis(), actor,
                    clientIp, "AUDIT_LOG_CLEAR", "audit_logs", details)
                    .withPrevHash(AuditHashChain.GENESIS);
            String clearHash = AuditHashChain.hash(clearEventBase);
            AuditLogRecord clearEvent = clearEventBase.withHash(clearHash);
            long[] result = storage.executeWrite(connection -> {
                long eventId = dao.insertReturningId(connection, clearEvent);
                if (eventId <= 0) {
                    throw new SQLException("审计清空事件写入失败：未返回自增 id");
                }
                int deleted = dao.clearExcept(connection, eventId);
                dao.upsertChainState(connection, eventId, clearHash, clearHash);
                return new long[]{eventId, deleted};
            });
            firstChainId = result[0];
            firstChainHash = clearHash;
            lastHash = clearHash;
            List<TrailEntry> trail = List.of(new TrailEntry(clearEvent, clearHash));
            appendAuditTrail(trail);
            forwardSyslog(trail);
            return new ClearResult(true, result[1], result[0], "已清空");
        }
    }

    /**
     * 审计保留期裁剪（P0-4 清理任务调用）：删除过期审计记录后同步刷新链首/链尾锚点，
     * 使正常保留期裁剪不会被误判为链断裂；SQL 与清理频率本身不变。
     *
     * @param beforeEpochMs 过期阈值（毫秒）
     * @return 删除行数
     * @throws SQLException SQL 失败
     */
    public int pruneBefore(long beforeEpochMs) throws SQLException {
        synchronized (writeGuard) {
            return storage.executeWrite(connection -> {
                int deleted = dao.deleteBefore(connection, beforeEpochMs);
                if (deleted > 0) {
                    // 合规关闭期间也可能裁剪历史链记录：只要之前存在链/锚点就刷新，
                    // 避免重新开启合规后从已删除的链尾继续。
                    AuditLogDao.ChainState state = dao.selectChainState(connection);
                    if (!state.empty() || dao.selectFirstChainRow(connection) != null) {
                        refreshChainAnchor(connection);
                    }
                }
                return deleted;
            });
        }
    }

    /** 按库内当前首尾链记录刷新 anchor（保留期裁剪/手工修复后使用）。 */
    private void refreshChainAnchor(java.sql.Connection connection) throws SQLException {
        AuditLogDao.ChainRow first = dao.selectFirstChainRow(connection);
        AuditLogDao.ChainRow last = dao.selectLastChainRow(connection);
        if (first == null || last == null) {
            dao.upsertChainState(connection, 0L, "", "");
            firstChainId = 0L;
            firstChainHash = "";
            lastHash = AuditHashChain.GENESIS;
            return;
        }
        String firstHash = AuditHashChain.hash(first.record());
        String lastHashValue = AuditHashChain.hash(last.record());
        dao.upsertChainState(connection, first.id(), firstHash, lastHashValue);
        // 同步内存链尾，保证裁剪后的下一条新记录仍接在现存最后一条之后
        firstChainId = first.id();
        firstChainHash = firstHash;
        lastHash = lastHashValue;
    }

    /**
     * 全量校验审计哈希链（启动时也调用一次）。
     *
     * @return 校验结果；{@code intact=false} 时 {@code brokenRecordId} 给出首个断裂点
     * @throws SQLException 读取失败
     */
    public ChainVerification verifyChain() throws SQLException {
        if (!isComplianceEnabled()) {
            return new ChainVerification(true, 0, 0, "合规关闭，未启用哈希链");
        }
        List<AuditLogDao.ChainRow> rows = storage.executeRead(dao::selectChainAscending);
        AuditLogDao.ChainState state = storage.executeRead(dao::selectChainState);
        if (rows.isEmpty()) {
            if (!state.empty()) {
                return new ChainVerification(false, 0, 0, "链锚点存在但 audit_logs 无链记录");
            }
            return new ChainVerification(true, 0, 0, "无审计链记录");
        }
        String expected = null;
        boolean anchoredStart = !state.empty();
        for (AuditLogDao.ChainRow row : rows) {
            String prev = row.record().prevHash();
            if (prev == null) {
                continue;
            }
            String actualHash = AuditHashChain.hash(row.record());
            // hash 列让我们可以直接定位被修改的那一行（旧数据无 hash 时跳过该行自身比对）
            if (row.record().hash() != null && !actualHash.equals(row.record().hash())) {
                return new ChainVerification(false, rows.size(), row.id(),
                        "记录自身哈希与内容不匹配（该记录可能被修改）");
            }
            if (expected == null) {
                // 正常保留期裁剪后，链首记录的 prev_hash 指向已按策略删除的历史记录；
                // 此时以 audit_chain_state.first_id/first_hash 作为可信起点（锚点缺失即报断裂）。
                if (anchoredStart && row.id() == state.firstId()) {
                    expected = actualHash;
                    continue;
                }
                if (!AuditHashChain.GENESIS.equals(prev)) {
                    return new ChainVerification(false, rows.size(), row.id(),
                            "首条链记录 prev_hash 不是 GENESIS");
                }
            } else if (!expected.equals(prev)) {
                return new ChainVerification(false, rows.size(), row.id(),
                        "prev_hash 与上一条记录哈希不一致（记录可能被修改或删除）");
            }
            expected = actualHash;
        }
        if (expected == null) {
            return new ChainVerification(true, 0, 0, "仅有旧记录（无哈希链）");
        }
        if (!state.empty()) {
            AuditLogDao.ChainRow first = rows.get(0);
            String firstActual = AuditHashChain.hash(first.record());
            if (state.firstId() != first.id() || !firstActual.equals(state.firstHash())) {
                return new ChainVerification(false, rows.size(), first.id(),
                        "链首锚点不匹配（链首记录可能被删除或修改）");
            }
            if (!state.lastHash().equals(expected)) {
                AuditLogDao.ChainRow last = rows.get(rows.size() - 1);
                return new ChainVerification(false, rows.size(), last.id(),
                        "链尾锚点不匹配（最后一条记录可能被删除或修改）");
            }
        }
        return new ChainVerification(true, rows.size(), 0, "哈希链完整");
    }

    /** 启动全量校验：断裂时 ERROR 并追加留痕文件（不阻塞启动）。 */
    private void verifyChainOnStartup() {
        try {
            ChainVerification result = verifyChain();
            if (!result.intact()) {
                System.err.println("[ERROR] 审计哈希链完整性校验失败: " + result.message()
                        + "（brokenRecordId=" + result.brokenRecordId() + "）");
                appendRawAuditTrail("INTEGRITY_FAILED|" + System.currentTimeMillis()
                        + "|" + result.message());
            } else if (result.checked() > 0) {
                System.out.println("[INFO] 审计哈希链完整性校验通过（" + result.checked() + " 条）");
            }
        } catch (SQLException | RuntimeException e) {
            System.err.println("[WARN] 审计哈希链启动校验失败（不阻断启动）: " + e.getMessage());
        }
    }

    public record ClearResult(boolean cleared, long deleted, long clearEventId, String message) {
    }

    public record ChainVerification(boolean intact, int checked, long brokenRecordId, String message) {
    }

    private record TrailEntry(AuditLogRecord record, String hash) {
    }

    /**
     * 停止刷盘线程并把队列剩余数据排空落盘（幂等）。
     * <p>
     * 由 {@link SqlitePersistenceService#close()}（进程退出 ShutdownHook 触发）调用；
     * 调用后 {@link #record} 不再接受新条目。
     */
    public void close() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        worker.interrupt();
        try {
            worker.join(3_000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        // join 后仍可能有漏网条目（极端时序），同步再排空一次
        List<AuditLogRecord> remaining = new ArrayList<>();
        queue.drainTo(remaining);
        writeBatch(remaining);
        // 降级文件残余兜底排空：worker 已停，直接批量落库后清空文件（绝不留无主证据）
        drainFallbackToStorage();
        closeFallbackChannel();
        closeSyslog();
    }


    /** 已降级写入降级文件的条数（诊断用）。 */
    public long fallbackCount() {
        return fallbackCount.get();
    }

    /**
     * 队列满时的同步降级落盘：把审计条目以单行文本追加写入降级文件
     * （格式：{@code ts|username|clientIp|action|target|details}，字段内
     * {@code \ | 换行 回车} 转义，UTF-8）。调用线程轻微阻塞是可接受代价——
     * 极端异常场景下司法留痕完整性优先于延迟。
     *
     * @param entry 审计条目
     * @return true 写入成功（条目已完整保留）；false 未启用降级或磁盘写入失败
     */
    private boolean appendFallback(AuditLogRecord entry) {
        Path file = fallbackFile;
        if (file == null) {
            return false;
        }
        synchronized (fallbackLock) {
            try {
                ensureFallbackChannelLocked(file);
                byte[] line = (entry.timestampEpochMs()
                        + "|" + escapeField(entry.username())
                        + "|" + escapeField(entry.clientIp())
                        + "|" + escapeField(entry.action())
                        + "|" + escapeField(entry.target())
                        + "|" + escapeField(entry.details())
                        + "\n").getBytes(StandardCharsets.UTF_8);
                // 追加写 = 绝对位置写到当前文件末尾（APPEND 语义的 Windows 兼容实现）
                fallbackChannel.write(ByteBuffer.wrap(line), fallbackChannel.size());
                fallbackCount.incrementAndGet();
                return true;
            } catch (IOException e) {
                // 降级也失败（磁盘真故障）：交回调用方走丢弃计数与节流 ERROR 告警
                return false;
            }
        }
    }

    /**
     * 后台捞取：队列空闲时把降级文件中的积压条目重新投递回 VIP 队列，
     * 并清空已消费内容（降级文件只是 SQLite 恢复前的中转站）。
     * 由 {@link #drainLoop} 在 poll 超时（队列空）时调用；读取→解析→截断
     * 全程持有 {@link #fallbackLock}，与调用线程的追加写严格互斥，
     * 不存在「消费与写入交错丢行」的窗口。
     */
    private void salvageFallback() {
        if (fallbackFile == null || !running.get()) {
            return;
        }
        synchronized (fallbackLock) {
            try {
                // 通道惰性打开必须覆盖捞取路径：重启恢复场景中，上次进程遗留的
                // 降级文件在本进程首次降级写之前也必须能被捞回（等保：残余审计
                // 绝不允许因「本进程没溢出过」而永远滞留在降级文件里）
                ensureFallbackChannelLocked(fallbackFile);
                long size = fallbackChannel.size();
                if (size == 0 || queue.remainingCapacity() <= 0) {
                    return;
                }
                int readLen = (int) Math.min(size, MAX_FALLBACK_READ_BYTES);
                byte[] data = readFullyAt(fallbackChannel, 0, readLen);
                if (data == null) {
                    return;
                }
                int valid = data.length;
                int lastNewline = lastLineBoundary(data, valid);
                if (lastNewline < 0) {
                    return;
                }
                int lineStart = 0;
                int consumed = 0;
                int limit = queue.remainingCapacity();
                int salvaged = 0;
                for (int i = 0; i <= lastNewline && salvaged < limit; i++) {
                    if (data[i] != '\n') {
                        continue;
                    }
                    String line = new String(data, lineStart, i - lineStart,
                            StandardCharsets.UTF_8);
                    AuditLogRecord parsed = parseFallbackLine(line);
                    if (parsed == null) {
                        // 单行损坏（手改文件/磁盘位翻转）：跳过该行避免卡死整条捞取通道，
                        // 原文输出到 stderr 留痕（受控处置，非静默丢弃）
                        System.err.println("[WARN] 审计降级文件存在无法解析的行，已跳过（原文留痕）: "
                                + line);
                    } else if (!queue.offer(parsed)) {
                        // 队列容量被并发灌入抢占：本行保留，下轮再捞（保序）
                        break;
                    } else {
                        salvaged++;
                    }
                    consumed = i + 1;
                    lineStart = i + 1;
                }
                if (consumed > 0) {
                    rewriteRemainder(data, consumed, valid);
                }
            } catch (IOException e) {
                System.err.println("[WARN] 审计降级文件捞取失败（保留现场，下轮重试）: "
                        + e.getMessage());
            }
        }
    }

    /**
     * 惰性打开降级文件通道（须已持有 {@link #fallbackLock}）。
     * Windows JDK 禁止 READ+APPEND 组合（IllegalArgumentException），而
     * APPEND+WRITE 通道又不可读（绝对位置读抛 NonReadableChannelException）；
     * 因此用 READ+WRITE 打开，追加语义由写前定位文件末尾
     * （绝对位置 {@code write(buffer, size)}）实现——所有读写均在锁内串行，
     * position 语义无竞争。
     */
    private void ensureFallbackChannelLocked(Path file) throws IOException {
        if (fallbackChannel == null) {
            fallbackChannel = FileChannel.open(file,
                    StandardOpenOption.CREATE, StandardOpenOption.READ,
                    StandardOpenOption.WRITE);
        }
    }

    /** 把 [from, valid) 的未消费字节写回文件头（truncate 后从位置 0 重写剩余内容）。 */
    private void rewriteRemainder(byte[] data, int from, int valid) throws IOException {
        int rest = valid - from;
        fallbackChannel.truncate(0);
        if (rest > 0) {
            fallbackChannel.write(ByteBuffer.wrap(data, from, rest), 0);
        }
    }

    /** close 排空兜底：读取降级文件全部残余批量直接落库（worker 已停，不走队列）。 */
    private void drainFallbackToStorage() {
        Path file = fallbackFile;
        if (file == null) {
            return;
        }
        synchronized (fallbackLock) {
            try {
                // 与捞取路径同因：close 时即使本进程从未降级写过（channel 为 null），
                // 也必须打开文件排空上次进程遗留的残余条目
                ensureFallbackChannelLocked(file);
                while (true) {
                    long size = fallbackChannel.size();
                    if (size == 0) {
                        return;
                    }
                    int readLen = (int) Math.min(size, MAX_FALLBACK_READ_BYTES);
                    byte[] data = readFullyAt(fallbackChannel, 0, readLen);
                    if (data == null) {
                        return;
                    }
                    int valid = data.length;
                    int lastNewline = lastLineBoundary(data, valid);
                    if (lastNewline < 0) {
                        // 无完整行（异常截断残留）：保留现场不再消费
                        return;
                    }
                    List<AuditLogRecord> batch = new ArrayList<>();
                    int lineStart = 0;
                    int consumed = 0;
                    for (int i = 0; i <= lastNewline; i++) {
                        if (data[i] != '\n') {
                            continue;
                        }
                        String line = new String(data, lineStart, i - lineStart,
                                StandardCharsets.UTF_8);
                        AuditLogRecord parsed = parseFallbackLine(line);
                        if (parsed == null) {
                            System.err.println("[WARN] 审计降级文件存在无法解析的行，"
                                    + "已跳过（原文留痕）: " + line);
                        } else {
                            batch.add(parsed);
                        }
                        consumed = i + 1;
                        lineStart = i + 1;
                    }
                    rewriteRemainder(data, consumed, valid);
                    writeBatch(batch);
                }
            } catch (IOException e) {
                System.err.println("[WARN] 关闭时审计降级文件排空失败（文件保留待人工处理）: "
                        + e.getMessage());
            }
        }
    }

    /** 关闭降级文件通道（close 序列末尾调用）。 */
    private void closeFallbackChannel() {
        synchronized (fallbackLock) {
            if (fallbackChannel != null) {
                try {
                    fallbackChannel.close();
                } catch (IOException ignored) {
                    // 关闭失败不影响已排空的数据
                }
                fallbackChannel = null;
            }
        }
    }

    /** 从指定位置读满 length 字节；不足（文件被外部截断等）返回实际读到的数组，null 表示无数据。 */
    private static byte[] readFullyAt(FileChannel channel, long position, int length)
            throws IOException {
        if (length <= 0) {
            return null;
        }
        byte[] data = new byte[length];
        ByteBuffer buffer = ByteBuffer.wrap(data);
        long pos = position;
        while (buffer.hasRemaining()) {
            int n = channel.read(buffer, pos);
            if (n < 0) {
                break;
            }
            pos += n;
        }
        int read = buffer.position();
        if (read <= 0) {
            return null;
        }
        return read == length ? data : java.util.Arrays.copyOf(data, read);
    }

    /** 最后一个换行符的下标（无完整行返回 -1）。 */
    private static int lastLineBoundary(byte[] data, int valid) {
        for (int i = valid - 1; i >= 0; i--) {
            if (data[i] == '\n') {
                return i;
            }
        }
        return -1;
    }

    /**
     * append-only 审计留痕：每行含
     * {@code ts|username|clientIp|action|target|details|prevHash|hash}，
     * 字段转义同降级文件。只在 SQLite 写成功后调用；任何 IOException/运行时异常
     * 只输出节流 WARN，绝不影响 SQLite 写入，也不进入 DNS 查询路径。
     * （格式字段顺序与实现一致：timestamp,username,clientIp,action,target,details,
     * prevHash,hash。）
     */
    private void appendAuditTrail(List<TrailEntry> entries) {
        if (entries == null || entries.isEmpty() || auditTrailFile == null) {
            return;
        }
        StringBuilder payload = new StringBuilder(entries.size() * 192);
        for (TrailEntry entry : entries) {
            AuditLogRecord record = entry.record();
            payload.append(record.timestampEpochMs())
                    .append('|').append(escapeField(record.username()))
                    .append('|').append(escapeField(record.clientIp()))
                    .append('|').append(escapeField(record.action()))
                    .append('|').append(escapeField(record.target()))
                    .append('|').append(escapeField(record.details()))
                    .append('|').append(record.prevHash() == null ? "" : record.prevHash())
                    .append('|').append(entry.hash())
                    .append('\n');
        }
        appendRawAuditTrail(payload.toString().stripTrailing());
    }

    /** 追加原始文本行（启动链断裂告警也使用）；失败只 WARN。 */
    private void appendRawAuditTrail(String text) {
        Path file = auditTrailFile;
        if (file == null || text == null || text.isBlank()) {
            return;
        }
        try {
            Files.writeString(file, text + System.lineSeparator(), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException | RuntimeException e) {
            long now = System.currentTimeMillis();
            long last = trailWarnAtMs.get();
            if (now - last >= 60_000L && trailWarnAtMs.compareAndSet(last, now)) {
                System.err.println("[WARN] 审计 append-only 留痕文件写入失败（不影响 SQLite 审计落库）: "
                        + e.getMessage());
            }
        }
    }

    /**
     * 可选 syslog 转发（合规开启且 logging.auditSyslogHost 非空时生效）：
     * UDP RFC 5426 单行消息；解析/发送失败只输出节流 WARN。
     */
    private void forwardSyslog(List<TrailEntry> entries) {
        if (entries == null || entries.isEmpty() || loggingConfigSupplier == null) {
            return;
        }
        DnsConfig.LoggingConfig logging;
        try {
            logging = loggingConfigSupplier.get();
        } catch (RuntimeException e) {
            return;
        }
        if (logging == null || logging.auditSyslogHost().isBlank()) {
            return;
        }
        synchronized (syslogLock) {
            try {
                if (syslogSocket == null) {
                    syslogSocket = new DatagramSocket();
                }
                InetAddress target = InetAddress.getByName(logging.auditSyslogHost());
                for (TrailEntry entry : entries) {
                    AuditLogRecord record = entry.record();
                    String line = "<134>1 " + Instant.ofEpochMilli(record.timestampEpochMs())
                            + " YiANDNS audit - " + escapeField(record.action())
                            + " " + escapeField(record.target())
                            + " " + escapeField(record.details())
                            + " hash=" + entry.hash();
                    byte[] bytes = line.getBytes(StandardCharsets.UTF_8);
                    syslogSocket.send(new DatagramPacket(bytes, bytes.length, target,
                            logging.auditSyslogPort()));
                }
            } catch (IOException | RuntimeException e) {
                long now = System.currentTimeMillis();
                long last = syslogWarnAtMs.get();
                if (now - last >= 60_000L && syslogWarnAtMs.compareAndSet(last, now)) {
                    System.err.println("[WARN] 审计 syslog 转发失败（不影响 SQLite 审计落库）: "
                            + e.getMessage());
                }
            }
        }
    }

    /** 关闭 syslog socket（close 序列调用）。 */
    private void closeSyslog() {
        synchronized (syslogLock) {
            if (syslogSocket != null) {
                try {
                    syslogSocket.close();
                } catch (RuntimeException ignored) {
                    // 关闭失败不影响已落库审计
                }
                syslogSocket = null;
            }
        }
    }

    /** 降级行字段转义：反斜杠、分隔符、换行、回车。 */
    private static String escapeField(String value) {
        return value.replace("\\", "\\\\")
                .replace("|", "\\p")
                .replace("\n", "\\n")
                .replace("\r", "\\r");
    }

    /**
     * 解析降级文件单行 → 审计条目（{@link #escapeField} 的逆操作，状态机逐字符还原）；
     * 字段数或时间戳格式损坏返回 null（调用方跳过并输出原文留痕）。
     */
    private static AuditLogRecord parseFallbackLine(String line) {
        try {
            List<String> fields = new ArrayList<>(6);
            StringBuilder current = new StringBuilder();
            boolean escaped = false;
            for (int i = 0; i < line.length(); i++) {
                char c = line.charAt(i);
                if (escaped) {
                    switch (c) {
                        case 'p' -> current.append('|');
                        case 'n' -> current.append('\n');
                        case 'r' -> current.append('\r');
                        case '\\' -> current.append('\\');
                        default -> current.append(c);
                    }
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '|') {
                    fields.add(current.toString());
                    current.setLength(0);
                } else {
                    current.append(c);
                }
            }
            fields.add(current.toString());
            if (fields.size() != 6) {
                return null;
            }
            return new AuditLogRecord(Long.parseLong(fields.get(0)), fields.get(1),
                    fields.get(2), fields.get(3), fields.get(4), fields.get(5));
        } catch (RuntimeException e) {
            return null;
        }
    }
}