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
 * 慢日志服务：热路径只做「阈值比较 + 轻量记录入队」，异步批量落盘。
 *
 * <p><b>大对象红线：</b>{@link #maybeRecord} 的入参只有域名、类型、耗时、时间、
 * 客户端 IP 五个标量；调用方不得传入 DNS 请求/响应/报文缓冲区。这样即使慢查询
 * 短时爆发，队列最多持有 8K 个几十字节的记录，堆内存可控。</p>
 *
 * <p><b>防磁盘膨胀：</b>{@value #DEFAULT_MAX_ROWS} 行硬上限由定时清理任务执行，
 * 与时间保留共存；阈值默认 500ms，可在日志设置页动态调整。</p>
 */
public final class SlowLogService {

    /** slow_logs 行数硬上限（建议值 50000）。 */
    public static final int DEFAULT_MAX_ROWS = 50_000;
    /** 默认队列容量。 */
    public static final int DEFAULT_QUEUE_CAPACITY = AsyncLogFlusher.DEFAULT_QUEUE_CAPACITY;

    private final SqliteStorage storage;
    private final SlowLogDao dao;
    private final LogRuntimeSettings settings;
    private final AsyncLogFlusher<SlowLogRecord> flusher;

    /**
     * 生产构造。
     *
     * @param storage  SQLite 存储
     * @param dao      slow_logs DAO
     * @param settings 运行时阈值（AtomicReference 缓存）
     * @param capacity 队列容量
     */
    SlowLogService(SqliteStorage storage, SlowLogDao dao, LogRuntimeSettings settings,
                   int capacity) {
        this(storage, dao, settings, capacity, true);
    }

    /** 测试构造：不启动后台线程，只验证阈值与入队语义。 */
    SlowLogService(SqliteStorage storage, SlowLogDao dao, LogRuntimeSettings settings,
                   int capacity, boolean startWorker) {
        this.storage = storage;
        this.dao = dao;
        this.settings = settings;
        this.flusher = new AsyncLogFlusher<>("slow-log-writer", "慢日志", storage,
                capacity, dao::batchInsert, startWorker);
    }

    /**
     * 若耗时达到当前阈值则记录一条慢日志（非阻塞）。
     *
     * @param timestampEpochMs 查询开始时间（epoch 毫秒）
     * @param clientIp         客户端 IP
     * @param domain           查询域名
     * @param queryType        查询类型（A/AAAA/...）
     * @param elapsedMs        查询耗时（毫秒）
     * @return true 达到阈值并成功入队；false 未达阈值或队列满（后者计入丢弃计数）
     */
    public boolean maybeRecord(long timestampEpochMs, String clientIp, String domain,
                               String queryType, long elapsedMs) {
        if (elapsedMs < settings.slowThresholdMs()) {
            return false;
        }
        return flusher.offer(new SlowLogRecord(timestampEpochMs, clientIp, domain,
                queryType, elapsedMs));
    }

    /**
     * 强制记录（测试/诊断用，仍走有界队列，不写盘）。
     *
     * @param record 轻量慢日志
     * @return true 入队成功
     */
    public boolean record(SlowLogRecord record) {
        return flusher.offer(record);
    }

    /**
     * 分页查询慢日志。
     *
     * @param query 过滤条件
     * @return 当前页记录
     * @throws SQLException 查询失败
     */
    public List<SlowLogRecord> query(LogQuery query) throws SQLException {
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

    /** 当前队列容量（测试）。 */
    int queueCapacity() {
        return flusher.capacity();
    }

    /**
     * 清空慢日志：丢弃队列中未落盘条目 + {@code DELETE FROM slow_logs}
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