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
 * 错误日志 {@code error_logs} 表 DAO（纯 JDBC）。
 *
 * <p>写经 {@link SqliteStorage} 写锁 + 事务；读经同一把锁串行访问共享连接。
 * 清理同时支持时间保留与行数硬上限（{@link #trimToMaxRows(Connection, int)}），
 * 后者使用 {@code ORDER BY timestamp DESC LIMIT 1 OFFSET max_rows} 子查询定位
 * 最旧保留行的 id，单条 DELETE 完成，避免低效 {@code NOT IN}。</p>
 */
public final class ErrorLogDao {

    private static final String INSERT_SQL =
            "INSERT INTO error_logs (timestamp, level, exception_class, message) VALUES (?,?,?,?)";

    private static final String SELECT_COLUMNS =
            "SELECT timestamp, level, exception_class, message FROM error_logs";

    ErrorLogDao() {
    }

    /**
     * 批量插入错误日志。
     *
     * @param connection 事务内连接
     * @param records    待落盘记录（null 元素忽略）
     * @return 实际插入行数
     * @throws SQLException 批量失败（外层事务回滚）
     */
    public int batchInsert(Connection connection, List<ErrorLogRecord> records) throws SQLException {
        if (records == null || records.isEmpty()) {
            return 0;
        }
        try (PreparedStatement ps = connection.prepareStatement(INSERT_SQL)) {
            int bound = 0;
            for (ErrorLogRecord record : records) {
                if (record == null) {
                    continue;
                }
                ps.setLong(1, record.timestampEpochMs());
                ps.setString(2, record.level());
                ps.setString(3, record.exceptionClass());
                ps.setString(4, record.message());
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
     * 分页查询错误日志（时间降序，最新在前）。
     *
     * @param connection 只读连接
     * @param query      时间范围 + 关键字 + limit/offset
     * @return 当前页记录
     * @throws SQLException 查询失败
     */
    public List<ErrorLogRecord> query(Connection connection, LogQuery query) throws SQLException {
        List<ErrorLogRecord> result = new ArrayList<>();
        String sql = SELECT_COLUMNS + whereClause(query)
                + " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            int index = bindWhere(ps, query, 1);
            ps.setInt(index++, query.limit());
            ps.setInt(index, query.offset());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(new ErrorLogRecord(rs.getLong(1), rs.getString(2),
                            rs.getString(3), rs.getString(4)));
                }
            }
        }
        return result;
    }

    /**
     * 统计满足条件的总行数（前端分页 total）。
     *
     * @param connection 只读连接
     * @param query      过滤条件（limit/offset 忽略）
     * @return 总行数
     * @throws SQLException 查询失败
     */
    public long count(Connection connection, LogQuery query) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT COUNT(*) FROM error_logs" + whereClause(query))) {
            bindWhere(ps, query, 1);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getLong(1) : 0L;
            }
        }
    }

    /**
     * 删除时间早于阈值的记录（命中 timestamp 索引）。
     *
     * @param connection    事务内连接
     * @param beforeEpochMs 毫秒阈值
     * @return 删除行数
     * @throws SQLException 删除失败
     */
    public int deleteBefore(Connection connection, long beforeEpochMs) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM error_logs WHERE timestamp < ?")) {
            ps.setLong(1, beforeEpochMs);
            return ps.executeUpdate();
        }
    }

    /**
     * 行数硬上限：只保留最新 {@code maxRows} 行，其余一次性删除。
     *
     * <p>等效于需求指定的
     * {@code DELETE FROM error_logs WHERE timestamp < (SELECT timestamp ... LIMIT 1 OFFSET max_rows)}，
     * 这里用 id 作为断点，额外保证同一毫秒内海量记录的顺序稳定（不会误删同秒新数据）。</p>
     *
     * @param connection 事务内连接
     * @param maxRows    保留行数，{@code <= 0} 时按默认 20000
     * @return 删除行数
     * @throws SQLException 删除失败
     */
    public int trimToMaxRows(Connection connection, int maxRows) throws SQLException {
        int keep = maxRows <= 0 ? ErrorLogService.DEFAULT_MAX_ROWS : maxRows;
        if (count(connection, LogQuery.latest(1)) <= keep) {
            return 0;
        }
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM error_logs WHERE id <= ("
                        + "SELECT id FROM error_logs ORDER BY timestamp DESC, id DESC LIMIT 1 OFFSET ?)")) {
            ps.setInt(1, keep);
            return ps.executeUpdate();
        }
    }

    /** 清空错误日志表。 */
    public int clear(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM error_logs")) {
            return ps.executeUpdate();
        }
    }

    /** 表内总行数（测试/自检辅助）。 */
    public long count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT COUNT(*) FROM error_logs");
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
            conditions.add("(level LIKE ? ESCAPE '\\' OR exception_class LIKE ? ESCAPE '\\'"
                    + " OR message LIKE ? ESCAPE '\\')");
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