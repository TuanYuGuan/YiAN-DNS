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

import java.sql.SQLException;
import java.util.List;
import java.util.Map;

/**
 * AI 疑似 DGA 威胁日志异步刷盘服务（观察模式，绝不拦截 DNS 响应）。
 *
 * <p>复用通用 {@link AsyncLogFlusher}：DNS 热路径只做一次非阻塞 {@code offer}，
 * 队列满时直接丢弃并每累计 {@value AsyncLogFlusher#DROP_WARN_INTERVAL} 条打印一次 WARN，
 * <b>绝不阻塞 DNS 主线程</b>；后台单虚拟线程攒批事务落盘。保留期由
 * {@link SqlitePersistenceService#cleanupOnce()} 与解析日志同一口径清理。</p>
 */
public final class AiDgaLogService {

    /** 默认队列容量（与错误/慢日志一致）。 */
    public static final int DEFAULT_QUEUE_CAPACITY = AsyncLogFlusher.DEFAULT_QUEUE_CAPACITY;

    private final SqliteStorage storage;
    private final AiDgaLogDao dao;
    private final AsyncLogFlusher<AiDgaLogRecord> flusher;

    /**
     * 生产构造。
     *
     * @param storage  SQLite 存储
     * @param dao      ai_dga_logs DAO
     * @param capacity 队列容量
     */
    AiDgaLogService(SqliteStorage storage, AiDgaLogDao dao, int capacity) {
        this(storage, dao, capacity, true);
    }

    /** 测试构造：{@code startWorker=false} 时不启动后台线程，仅验证入队语义。 */
    AiDgaLogService(SqliteStorage storage, AiDgaLogDao dao, int capacity, boolean startWorker) {
        this.storage = storage;
        this.dao = dao;
        this.flusher = new AsyncLogFlusher<>("ai-dga-log-writer", "AI疑似威胁日志", storage,
                capacity, dao::batchInsert, startWorker);
    }

    /**
     * 记录一条疑似 DGA 命中（非阻塞）。调用方已完成阈值比较。
     *
     * @param clientIp    客户端 IP
     * @param domain      查询域名
     * @param probability 模型恶意概率 {@code [0,1]}
     * @return true 入队成功；false 队列满被丢弃（计入丢弃计数）
     */
    public boolean record(String clientIp, String domain, double probability) {
        return flusher.offer(new AiDgaLogRecord(System.currentTimeMillis(), clientIp, domain,
                probability));
    }

    /**
     * 分页查询 AI 疑似威胁日志。
     *
     * @param query 过滤条件
     * @return 当前页记录
     * @throws SQLException 查询失败
     */
    public List<AiDgaLogRecord> query(LogQuery query) throws SQLException {
        return storage.executeRead(connection -> dao.query(connection, query));
    }

    /**
     * 一组归一化域名在窗口内的最新恶意概率（查询日志详情回显专用，
     * 口径见 {@link AiDgaLogDao#latestProbabilityByDomains}）。
     *
     * @param domains     归一化域名列表（小写去尾点）
     * @param fromEpochMs 窗口起点（含）
     * @param toEpochMs   窗口终点（含）
     * @return 域名 → 最新概率；无命中的域名不进 map
     * @throws SQLException 查询失败
     */
    public Map<String, Double> latestProbabilityByDomains(List<String> domains, long fromEpochMs,
                                                           long toEpochMs) throws SQLException {
        return storage.executeRead(connection ->
                dao.latestProbabilityByDomains(connection, fromEpochMs, toEpochMs, domains));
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
     * 清空 AI 疑似威胁日志：丢弃队列中未落盘条目 + {@code DELETE FROM
     * ai_dga_logs}（管理端「清除保存数据」联动，与后台刷盘 writeGuard
     * 互斥，模式同 {@code AuditLogService.clearAll()}）。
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