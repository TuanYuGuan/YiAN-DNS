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

import com.example.dns.logging.QueryLogEntry;
import com.example.dns.logging.QueryLogStore;

import java.io.IOException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.LongSupplier;

/**
 * 解析日志的 SQLite 持久化 store（实现 logging 模块 {@link QueryLogStore} SPI）。
 * <p>
 * 线程模型：{@code append/flush/purge/clear/close} 全部由
 * {@code QueryLogService} 的单一后台写线程（querylog-writer 虚拟线程）串行调用，
 * 本身即"内存队列 → 批量落盘"的异步通道，DNS 查询线程不会触达本类——
 * 满足"查询热路径禁止同步 SQLite 写入"的架构红线。
 * <p>
 * 批量策略：条目先攒入进程内 buffer，攒满阈值或写线程轮次结束（flush）时
 * 一次性走 {@link SqliteStorage#executeWrite} 事务提交，减少 fsync 次数；
 * 保留时长使用独立的 {@code storage.queryLogRetention} 配置（毫秒）。
 */
public final class SqliteQueryLogStore implements QueryLogStore {

    /** 攒批阈值：单批 INSERT 条数上限。 */
    static final int BATCH_THRESHOLD = 512;

    private final SqliteStorage storage;
    private final QueryLogDao dao;
    private final QueryHourAggregator queryHour;
    private final long retentionMillis;
    private final LongSupplier retentionMillisSupplier;
    private final List<QueryLogEntry> buffer;
    private boolean closed;

    SqliteQueryLogStore(SqliteStorage storage, QueryLogDao dao, QueryHourAggregator queryHour,
                        long retentionMillis) {
        this(storage, dao, queryHour, retentionMillis, null);
    }

    SqliteQueryLogStore(SqliteStorage storage, QueryLogDao dao, QueryHourAggregator queryHour,
                        long retentionMillis, LongSupplier retentionMillisSupplier) {
        this.storage = storage;
        this.dao = dao;
        this.queryHour = queryHour;
        this.retentionMillis = retentionMillis;
        this.retentionMillisSupplier = retentionMillisSupplier;
        this.buffer = new ArrayList<>(BATCH_THRESHOLD);
    }

    // 常规路径由 querylog-writer 单线程串行调用；加 synchronized 是为兜底
    // 进程停机时 ShutdownHook 通道与本 store.close() 的偶发并发（buffer 为 ArrayList）。
    @Override
    public synchronized void append(QueryLogEntry entry) throws IOException {
        if (closed || entry == null) {
            return;
        }
        buffer.add(entry);
        if (buffer.size() >= BATCH_THRESHOLD) {
            flushLocked();
        }
    }

    /** 把攒批条目批量写入 query_logs（单事务）。 */
    @Override
    public synchronized void flush() throws IOException {
        flushLocked();
    }

    private void flushLocked() throws IOException {
        if (buffer.isEmpty()) {
            return;
        }
        List<QueryLogEntry> batch = new ArrayList<>(buffer);
        buffer.clear();
        try {
            storage.executeWrite(connection -> dao.batchInsert(connection, batch));
        } catch (SQLException | RuntimeException e) {
            throw new IOException("SQLite 查询日志批量落盘失败: " + e.getMessage(), e);
        }
    }

    /** 按 {@code storage.queryLogRetention} 删除过期行（querylog-writer 每小时触发）。 */
    @Override
    public synchronized void purge() throws IOException {
        long threshold = System.currentTimeMillis() - effectiveRetentionMillis();
        try {
            storage.executeWrite(connection -> dao.deleteBefore(connection, threshold));
        } catch (SQLException | RuntimeException e) {
            throw new IOException("SQLite 查询日志过期清理失败: " + e.getMessage(), e);
        }
    }

    /** 当前生效保留时长：动态供应器优先，异常/非正值回退构造期固定值。 */
    private long effectiveRetentionMillis() {
        LongSupplier supplier = retentionMillisSupplier;
        if (supplier == null) {
            return retentionMillis;
        }
        try {
            long value = supplier.getAsLong();
            return value > 0 ? value : retentionMillis;
        } catch (RuntimeException e) {
            return retentionMillis;
        }
    }

    /** 清空表 + 丢弃未落盘 buffer（管理端"清除保存数据"）。 */
    @Override
    public synchronized void clear() throws IOException {
        buffer.clear();
        try {
            // 同事务清空 query_logs 与 IP 小时桶，避免清表后旧 Top5 残留
            storage.executeWrite(connection -> {
                int removed = dao.clear(connection);
                if (queryHour != null) {
                    queryHour.clearInTransaction(connection);
                }
                return removed;
            });
        } catch (SQLException | RuntimeException e) {
            throw new IOException("SQLite 查询日志清空失败: " + e.getMessage(), e);
        }
    }

    /** 读取重启回填需要的最近条目（管理期一次性读取，不占写线程）。 */
    public synchronized List<QueryLogEntry> loadRecent(int limit) throws IOException {
        try {
            return storage.executeRead(connection -> dao.recent(connection, limit));
        } catch (SQLException | RuntimeException e) {
            throw new IOException("SQLite 查询日志回读失败: " + e.getMessage(), e);
        }
    }

    /**
     * 分页查询已落盘解析日志（日志看板 REST 专用，SQL 层 LIMIT/OFFSET 物理分页）。
     *
     * <p>口径说明：结果以 {@code query_logs} 表为准，尚未刷盘的攒批缓冲
     * （≤512 条、秒级刷盘周期）不计入，翻页窗口内一致性有保障。</p>
     *
     * @param query 时间范围 + 关键字 + limit/offset
     * @return 当前页条目（时间降序）
     * @throws IOException 查询失败
     */
    public synchronized List<QueryLogEntry> queryPage(LogQuery query) throws IOException {
        try {
            return storage.executeRead(connection -> dao.queryPage(connection, query));
        } catch (SQLException | RuntimeException e) {
            throw new IOException("SQLite 解析日志分页查询失败: " + e.getMessage(), e);
        }
    }

    /**
     * 统计满足条件的解析日志总行数（与 {@link #queryPage} 同 WHERE；
     * 调用方必须携带 from 时间约束，禁止无条件全表 COUNT）。
     *
     * @param query 过滤条件（limit/offset 忽略）
     * @return 总行数
     * @throws IOException 查询失败
     */
    public synchronized long countPage(LogQuery query) throws IOException {
        try {
            return storage.executeRead(connection -> dao.countPage(connection, query));
        } catch (SQLException | RuntimeException e) {
            throw new IOException("SQLite 解析日志计数失败: " + e.getMessage(), e);
        }
    }

    /**
     * 时间窗内请求量最高的客户端 IP 榜（流量看板 Top5 专用；强制带时间约束）。
     *
     * @param sinceEpochMs 窗口起点（含，epoch 毫秒）
     * @param limit        条数上限
     * @return 按命中数降序的 IP 榜
     * @throws IOException 查询失败
     */
    public synchronized List<QueryLogDao.ClientHit> topClients(long sinceEpochMs, int limit)
            throws IOException {
        try {
            return storage.executeRead(connection -> dao.topClients(connection, sinceEpochMs, limit));
        } catch (SQLException | RuntimeException e) {
            throw new IOException("SQLite 客户端 IP 聚合查询失败: " + e.getMessage(), e);
        }
    }

    @Override
    public synchronized void close() throws IOException {
        flushLocked();
        closed = true;
    }
}