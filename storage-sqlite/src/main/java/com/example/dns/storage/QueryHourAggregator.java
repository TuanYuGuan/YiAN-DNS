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

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 流量看板客户端 IP 排行的小时桶物化聚合器。
 *
 * <p><b>时间积分</b>：Top5 查询对小时桶做 {@code SUM(cnt)}，不再 24h 扫 query_logs 明细。</p>
 *
 * <p><b>写放大控制</b>：{@link #accumulateBatch(Connection, List)} 先在内存把本批
 * {@code (client_ip, hour)} 合并成 delta，再按「每个 key 一次 UPSERT(cnt=cnt+delta)」写回，
 * 而非逐条 +1——同批 HTTP 客户端高度集中时写放大可降到个位数。</p>
 *
 * <p><b>事务一致性</b>：由 {@link SqliteQueryLogStore} 的 {@code executeWrite} 传入事务连接，
 * 与 query_logs 明细插入同一事务。</p>
 */
public final class QueryHourAggregator {

    private static final long HOUR_MS = QueryHourDao.HOUR_MS;

    private final SqliteStorage storage;
    private final QueryHourDao dao;

    QueryHourAggregator(SqliteStorage storage, QueryHourDao dao) {
        this.storage = storage;
        this.dao = dao;
    }

    /** 批量物化 key：客户端 IP + 小时桶。 */
    private record IpHour(String ip, long hour) {
    }

    /**
     * 在明细写事务内批量物化 IP 小时桶（batch 内先合并 delta 再 UPSERT）。
     *
     * @param connection 已开启的事务连接
     * @param entries    本批解析日志
     * @throws SQLException 物化失败（事务回滚，与明细强一致）
     */
    void accumulateBatch(Connection connection, List<QueryLogEntry> entries) throws SQLException {
        if (entries == null || entries.isEmpty()) {
            return;
        }
        Map<IpHour, Long> delta = new LinkedHashMap<>();
        for (QueryLogEntry entry : entries) {
            if (entry == null) {
                continue;
            }
            String ip = entry.clientAddress();
            if (ip == null || ip.isEmpty()) {
                continue;
            }
            IpHour key = new IpHour(ip, hourFloor(entry.timestampEpochMs()));
            delta.merge(key, 1L, Long::sum);
        }
        if (delta.isEmpty()) {
            return;
        }
        try (PreparedStatement ps = connection.prepareStatement(QueryHourDao.UPSERT_SQL)) {
            for (Map.Entry<IpHour, Long> item : delta.entrySet()) {
                ps.setString(1, QueryHourDao.TYPE_CLIENT_IP);
                ps.setString(2, item.getKey().ip());
                ps.setLong(3, item.getKey().hour());
                ps.setLong(4, item.getValue());
                ps.addBatch();
            }
            ps.executeBatch();
        }
    }

    /**
     * 最近窗口内请求量最高的客户端 IP（读小时桶 SUM）。
     *
     * @param sinceEpochMs 窗口起点（含，毫秒）
     * @param limit        Top N
     * @return 按命中数降序的 IP 榜
     * @throws SQLException 查询失败
     */
    public List<QueryLogDao.ClientHit> topClientIps(long sinceEpochMs, int limit)
            throws SQLException {
        return storage.executeRead(connection ->
                dao.topClientIps(connection, hourFloor(sinceEpochMs), limit));
    }

    /** 历史回填（幂等覆盖）。 */
    public void backfill() throws SQLException {
        storage.executeWrite(dao::backfill);
    }

    /** 清理早于阈值的小时桶（保留期由清理任务统一传 7d 口径）。 */
    int deleteBefore(long cutoffEpochMs) throws SQLException {
        return storage.executeWrite(connection ->
                dao.deleteBefore(connection, hourFloor(cutoffEpochMs)));
    }

    /** 清空小时桶（在调用方已开启的事务连接内执行，与 query_logs 清表原子一致）。 */
    void clearInTransaction(Connection connection) throws SQLException {
        dao.clear(connection);
    }

    /** 小时桶行数（诊断/测试）。 */
    public long count() throws SQLException {
        return storage.executeRead(dao::count);
    }

    /** 毫秒 → 小时对齐（向下取整）。 */
    static long hourFloor(long epochMs) {
        return (epochMs / HOUR_MS) * HOUR_MS;
    }
}