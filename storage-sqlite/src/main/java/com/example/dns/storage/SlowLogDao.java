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

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * 慢日志 {@code slow_logs} 表 DAO（纯 JDBC）。
 *
 * <p>行数硬上限 {@link #trimToMaxRows(Connection, int)} 是防止「死循环慢查询」
 * 短期撑爆磁盘的最后一道闸门：保留最新 50000 行，超出部分单条 DELETE 回收。</p>
 */
public final class SlowLogDao {

    private static final String INSERT_SQL =
            "INSERT INTO slow_logs (timestamp, client_ip, domain, type, elapsed_ms)"
                    + " VALUES (?,?,?,?,?)";
    private static final String SELECT_COLUMNS =
            "SELECT timestamp, client_ip, domain, type, elapsed_ms FROM slow_logs";

    SlowLogDao() {
    }

    /**
     * 批量插入慢日志。
     *
     * @param connection 事务内连接
     * @param records    待落盘记录（null 元素忽略）
     * @return 实际插入行数
     * @throws SQLException 批量失败（外层事务回滚）
     */
    public int batchInsert(Connection connection, List<SlowLogRecord> records)
            throws SQLException {
        if (records == null || records.isEmpty()) {
            return 0;
        }
        try (PreparedStatement ps = connection.prepareStatement(INSERT_SQL)) {
            int bound = 0;
            for (SlowLogRecord record : records) {
                if (record == null) {
                    continue;
                }
                ps.setLong(1, record.timestampEpochMs());
                ps.setString(2, record.clientIp());
                ps.setString(3, record.domain());
                ps.setString(4, record.queryType());
                ps.setLong(5, record.elapsedMs());
                ps.addBatch();
                bound++;
            }
            if (bound == 0) {
                return 0;
            }
            ps.executeBatch();
            return bound;
        }
    }

    /**
     * 分页查询慢日志（时间降序）。
     *
     * @param connection 只读连接
     * @param query      过滤条件
     * @return 当前页记录
     * @throws SQLException 查询失败
     */
    public List<SlowLogRecord> query(Connection connection, LogQuery query) throws SQLException {
        List<SlowLogRecord> result = new ArrayList<>();
        String sql = SELECT_COLUMNS + whereClause(query)
                + " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            int index = bindWhere(ps, query, 1);
            ps.setInt(index++, query.limit());
            ps.setInt(index, query.offset());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(new SlowLogRecord(rs.getLong(1), rs.getString(2),
                            rs.getString(3), rs.getString(4), rs.getLong(5)));
                }
            }
        }
        return result;
    }

    /**
     * 统计满足条件的总行数。
     *
     * @param connection 只读连接
     * @param query      过滤条件
     * @return 总行数
     * @throws SQLException 查询失败
     */
    public long count(Connection connection, LogQuery query) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT COUNT(*) FROM slow_logs" + whereClause(query))) {
            bindWhere(ps, query, 1);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getLong(1) : 0L;
            }
        }
    }

    /**
     * 删除时间早于阈值的记录。
     *
     * @param connection    事务内连接
     * @param beforeEpochMs 毫秒阈值
     * @return 删除行数
     * @throws SQLException 删除失败
     */
    public int deleteBefore(Connection connection, long beforeEpochMs) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM slow_logs WHERE timestamp < ?")) {
            ps.setLong(1, beforeEpochMs);
            return ps.executeUpdate();
        }
    }

    /**
     * 行数硬上限：只保留最新 {@code maxRows} 行。
     *
     * <p>使用 {@code ORDER BY timestamp DESC, id DESC LIMIT 1 OFFSET max_rows}
     * 定位第 max_rows+1 条（即最旧的保留边界）的 id，再 {@code id <= 边界} 一次删除，
     * 不使用 {@code NOT IN}（全表扫描 + 临时表，数据量大时会把磁盘打满）。</p>
     *
     * @param connection 事务内连接
     * @param maxRows    保留行数，{@code <= 0} 时按默认 50000
     * @return 删除行数
     * @throws SQLException 删除失败
     */
    public int trimToMaxRows(Connection connection, int maxRows) throws SQLException {
        int keep = maxRows <= 0 ? SlowLogService.DEFAULT_MAX_ROWS : maxRows;
        if (count(connection, LogQuery.latest(1)) <= keep) {
            return 0;
        }
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM slow_logs WHERE id <= ("
                        + "SELECT id FROM slow_logs ORDER BY timestamp DESC, id DESC LIMIT 1 OFFSET ?)")) {
            ps.setInt(1, keep);
            return ps.executeUpdate();
        }
    }

    /** 清空慢日志表。 */
    public int clear(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM slow_logs")) {
            return ps.executeUpdate();
        }
    }

    /** 表内总行数（测试/自检辅助）。 */
    public long count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT COUNT(*) FROM slow_logs");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }

    static String whereClause(LogQuery query) {
        List<String> conditions = new ArrayList<>();
        if (query.hasFrom()) {
            conditions.add("timestamp >= ?");
        }
        if (query.hasTo()) {
            conditions.add("timestamp <= ?");
        }
        if (query.hasKeyword()) {
            conditions.add("(client_ip LIKE ? ESCAPE '\\' OR domain LIKE ? ESCAPE '\\'"
                    + " OR type LIKE ? ESCAPE '\\')");
        }
        return conditions.isEmpty() ? "" : " WHERE " + String.join(" AND ", conditions);
    }

    /** 包内共享：{@link UnifiedLogDao} 的 UNION ALL 分支复用同一 WHERE/绑定顺序. */
    static int bindWhere(PreparedStatement ps, LogQuery query, int start)
            throws SQLException {
        int index = start;
        if (query.hasFrom()) {
            ps.setLong(index++, query.fromEpochMs());
        }
        if (query.hasTo()) {
            ps.setLong(index++, query.toEpochMs());
        }
        if (query.hasKeyword()) {
            String like = LogSql.likePattern(query.keyword());
            ps.setString(index++, like);
            ps.setString(index++, like);
            ps.setString(index++, like);
        }
        return index;
    }
}