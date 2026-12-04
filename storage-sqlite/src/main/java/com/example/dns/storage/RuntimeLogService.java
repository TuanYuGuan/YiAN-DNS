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
 * 运行日志服务：服务启动/停止、监听状态、热更新等系统轨迹。
 *
 * <p>与错误/慢日志共用有界队列 + 单虚拟线程批量落盘模型；热路径只做
 * {@code offer}，队列满直接丢弃并计数，不阻塞 DNS 查询线程。</p>
 */
public final class RuntimeLogService {

    /** 默认队列容量。 */
    public static final int DEFAULT_QUEUE_CAPACITY = AsyncLogFlusher.DEFAULT_QUEUE_CAPACITY;

    private final SqliteStorage storage;
    private final RuntimeLogDao dao;
    private final AsyncLogFlusher<RuntimeLogRecord> flusher;

    /**
     * 生产构造。
     *
     * @param storage  SQLite 存储
     * @param dao      runtime_logs DAO
     * @param capacity 队列容量
     */
    RuntimeLogService(SqliteStorage storage, RuntimeLogDao dao, int capacity) {
        this(storage, dao, capacity, true);
    }

    /** 测试构造：不启动后台线程，只验证入队语义。 */
    RuntimeLogService(SqliteStorage storage, RuntimeLogDao dao, int capacity,
                      boolean startWorker) {
        this.storage = storage;
        this.dao = dao;
        this.flusher = new AsyncLogFlusher<>("runtime-log-writer", "运行日志", storage,
                capacity, dao::batchInsert, startWorker);
    }

    /**
     * 记录一条运行日志（非阻塞）。
     *
     * @param eventType 事件类型英文常量
     * @param message   事件描述
     * @return true 入队成功；false 队列满被丢弃
     */
    public boolean record(String eventType, String message) {
        return flusher.offer(new RuntimeLogRecord(System.currentTimeMillis(), eventType, message));
    }

    /** INFO 语义（统一走 record）。 */
    public boolean info(String eventType, String message) {
        return record(eventType, message);
    }

    /** WARN 语义（统一走 record）。 */
    public boolean warn(String eventType, String message) {
        return record(eventType, message);
    }

    /** ERROR 语义（统一走 record）。 */
    public boolean error(String eventType, String message) {
        return record(eventType, message);
    }

    /**
     * 分页查询运行日志。
     *
     * @param query 过滤条件
     * @return 当前页记录
     * @throws SQLException 查询失败
     */
    public List<RuntimeLogRecord> query(LogQuery query) throws SQLException {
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

    /** 表内总行数。 */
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
     * 清空运行日志：丢弃队列中未落盘条目 + {@code DELETE FROM runtime_logs}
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