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

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 操作日志异步刷盘服务：调用线程（管理面请求处理线程）只做 {@link #record} 的
 * {@code offer}（O(1) 无阻塞），真正的 SQLite 批量写入由单条后台虚拟线程完成。
 * <p>
 * 雷区规避：
 * <ul>
 *   <li>写 SQL 全部集中在一条后台线程 → 天然串行，不存在多线程争抢 {@code SQLITE_BUSY}；</li>
 *   <li>队列有界（默认 {@value #DEFAULT_QUEUE_CAPACITY}），满则丢弃并计数
 *       （宁丢日志不背压管理面）；</li>
 *   <li>{@link #close()} 与进程 {@code ShutdownHook}（由
 *       {@link SqlitePersistenceService} 统一注册）都会把队列剩余数据排空落盘，
 *       平缓重启不丢数据。</li>
 * </ul>
 */
public final class AuditLogService {

    /** 默认队列容量。 */
    public static final int DEFAULT_QUEUE_CAPACITY = 8_192;

    /** 单批最大条数：poll 首条后 drainTo 续批。 */
    private static final int BATCH_SIZE = 128;

    private final SqliteStorage storage;
    private final AuditLogDao dao;
    private final BlockingQueue<AuditLogRecord> queue;
    /** 批次落盘与整表清理的互斥闸门（防止清理后旧批次回写）。 */
    private final Object writeGuard = new Object();
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final AtomicLong dropped = new AtomicLong();
    private final Thread worker;

    AuditLogService(SqliteStorage storage, AuditLogDao dao, int queueCapacity) {
        this.storage = storage;
        this.dao = dao;
        this.queue = new LinkedBlockingQueue<>(Math.max(64, queueCapacity));
        this.worker = Thread.ofVirtual().name("audit-log-writer").start(this::drainLoop);
    }

    /**
     * 记录一条操作日志（非阻塞），并携带客户端 IP。
     *
     * @param username 操作者（null 归一为 anonymous）
     * @param clientIp 客户端 IP（登录/配置修改等管理面操作）
     * @param action   动作标识，如 LOGIN_SUCCESS / CONFIG_UPDATE
     * @param target   作用对象
     * @param details  附加信息（超长自动截断）
     * @return true 入队成功；false 队列已满被丢弃（{@link #droppedCount()} 累加）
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
     * @return true 入队成功；false 队列满丢弃
     */
    public boolean record(AuditLogRecord entry) {
        if (entry == null || !running.get()) {
            return false;
        }
        if (queue.offer(entry)) {
            return true;
        }
        dropped.incrementAndGet();
        return false;
    }

    /** 因队列满被丢弃的条数（诊断用）。 */
    public long droppedCount() {
        return dropped.get();
    }

    /** 当前排队待落盘条数。 */
    public int pendingCount() {
        return queue.size();
    }

    private void drainLoop() {
        List<AuditLogRecord> batch = new ArrayList<>(BATCH_SIZE);
        while (running.get() || !queue.isEmpty()) {
            try {
                AuditLogRecord first = queue.poll(200, TimeUnit.MILLISECONDS);
                if (first == null) {
                    continue;
                }
                batch.add(first);
                queue.drainTo(batch, BATCH_SIZE - 1);
                writeBatch(batch);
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
        writeBatch(batch);
    }

    private void writeBatch(List<AuditLogRecord> batch) {
        if (batch.isEmpty()) {
            return;
        }
        // 与 clearAll 互斥：避免"清表之后旧批次又写回"造成清理不彻底
        synchronized (writeGuard) {
            try {
                storage.executeWrite(connection -> dao.batchInsert(connection, batch));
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
        queue.clear();
        synchronized (writeGuard) {
            storage.executeWrite(dao::clear);
        }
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
    }
}