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
import java.util.List;

/**
 * 错误日志服务：等级阈值判断 + 有界队列 + 异步批量落盘。
 *
 * <p>热路径（上游失败/解析异常）调用 {@link #record(LogLevel, String, String)}：
 * 先做一次 {@link LogRuntimeSettings#isErrorLevelEnabled(LogLevel)}（AtomicReference
 * 读 + ordinal 比较），达到阈值才 {@code offer}，<b>绝不同步写 SQLite</b>。</p>
 *
 * <p>数据库层另有 {@value #DEFAULT_MAX_ROWS} 行硬上限，由每小时清理任务执行，
 * 与时间保留共同构成防磁盘膨胀的双保险。</p>
 */
public final class ErrorLogService {

    /** error_logs 行数硬上限（约 20000 行，压测时按最坏消息 2KB 估算约 40MB）。 */
    public static final int DEFAULT_MAX_ROWS = 20_000;
    /** 默认队列容量。 */
    public static final int DEFAULT_QUEUE_CAPACITY = AsyncLogFlusher.DEFAULT_QUEUE_CAPACITY;

    private final SqliteStorage storage;
    private final ErrorLogDao dao;
    private final LogRuntimeSettings settings;
    private final AsyncLogFlusher<ErrorLogRecord> flusher;

    /**
     * 生产构造：立即启动后台刷盘虚拟线程。
     *
     * @param storage  SQLite 存储
     * @param dao      error_logs DAO
     * @param settings 运行时阈值（AtomicReference 缓存）
     * @param capacity 队列容量
     */
    ErrorLogService(SqliteStorage storage, ErrorLogDao dao, LogRuntimeSettings settings,
                    int capacity) {
        this(storage, dao, settings, capacity, true);
    }

    /** 测试构造：{@code startWorker=false} 便于验证队列满时的非阻塞行为。 */
    ErrorLogService(SqliteStorage storage, ErrorLogDao dao, LogRuntimeSettings settings,
                    int capacity, boolean startWorker) {
        this.storage = storage;
        this.dao = dao;
        this.settings = settings;
        this.flusher = new AsyncLogFlusher<>("error-log-writer", "错误日志", storage,
                capacity, dao::batchInsert, startWorker);
    }

    /**
     * 记录一条错误日志（非阻塞）。
     *
     * @param level          等级；低于当前阈值时直接丢弃（不计入 dropped）
     * @param exceptionClass 异常类名，可为空
     * @param message        错误信息（自动截断）
     * @return true 入队成功；false 低于阈值/队列满（后者计入 {@link #droppedCount()}）
     */
    public boolean record(LogLevel level, String exceptionClass, String message) {
        if (!settings.isErrorLevelEnabled(level)) {
            return false;
        }
        return flusher.offer(new ErrorLogRecord(System.currentTimeMillis(), level.name(),
                exceptionClass, message));
    }

    /** 记录 WARN 级。 */
    public boolean warn(String exceptionClass, String message) {
        return record(LogLevel.WARN, exceptionClass, message);
    }

    /** 记录 ERROR 级。 */
    public boolean error(String exceptionClass, String message) {
        return record(LogLevel.ERROR, exceptionClass, message);
    }

    /** 记录 FATAL 级。 */
    public boolean fatal(String exceptionClass, String message) {
        return record(LogLevel.FATAL, exceptionClass, message);
    }

    /**
     * 分页查询错误日志（REST 管理面，低频）。
     *
     * @param query 时间范围/关键字/分页
     * @return 当前页记录
     * @throws SQLException 查询失败
     */
    public List<ErrorLogRecord> query(LogQuery query) throws SQLException {
        return storage.executeRead(connection -> dao.query(connection, query));
    }

    /**
     * 满足条件的总行数。
     *
     * @param query 过滤条件
     * @return 总行数
     * @throws SQLException 查询失败
     */
    public long count(LogQuery query) throws SQLException {
        return storage.executeRead(connection -> dao.count(connection, query));
    }

    /** 表内总行数（测试/诊断）。 */
    public long countAll() throws SQLException {
        return storage.executeRead(dao::count);
    }

    /** 队列满被丢弃的条数。 */
    public long droppedCount() {
        return flusher.droppedCount();
    }

    /** 当前积压条数。 */
    public int pendingCount() {
        return flusher.pendingCount();
    }

    /**
     * 清空错误日志：丢弃队列中未落盘条目 + {@code DELETE FROM error_logs}
     * （管理端「清除保存数据」联动，writeGuard 互斥，模式同
     * {@code AuditLogService.clearAll()}）。
     *
     * @throws SQLException 删表失败（调用方转 500 提示）
     */
    public void clearAll() throws SQLException {
        flusher.clearAll(dao::clear);
    }

    /** 停止刷盘并排空队列。 */
    public void close() {
        flusher.close();
    }
}