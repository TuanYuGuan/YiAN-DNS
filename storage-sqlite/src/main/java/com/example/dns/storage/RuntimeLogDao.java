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
 * 运行日志 {@code runtime_logs} 表 DAO（纯 JDBC）。
 * 只做 CRUD + 分页查询 + 时间保留清理；写入全部由后台虚拟线程执行。
 */
public final class RuntimeLogDao {

    private static final String INSERT_SQL =
            "INSERT INTO runtime_logs (timestamp, event_type, message) VALUES (?,?,?)";
    private static final String SELECT_COLUMNS =
            "SELECT timestamp, event_type, message FROM runtime_logs";

    RuntimeLogDao() {
    }

    /**
     * 批量插入运行日志。
     *
     * @param connection 事务内连接
     * @param records    待落盘记录（null 元素忽略）
     * @return 实际插入行数
     * @throws SQLException 批量失败（外层事务回滚）
     */
    public int batchInsert(Connection connection, List<RuntimeLogRecord> records)
            throws SQLException {
        if (records == null || records.isEmpty()) {
            return 0;
        }
        try (PreparedStatement ps = connection.prepareStatement(INSERT_SQL)) {
            int bound = 0;
            for (RuntimeLogRecord record : records) {
                if (record == null) {
                    continue;
                }
                ps.setLong(1, record.timestampEpochMs());
                ps.setString(2, record.eventType());
                ps.setString(3, record.message());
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
     * 分页查询运行日志（时间降序）。
     *
     * @param connection 只读连接
     * @param query      过滤条件
     * @return 当前页记录
     * @throws SQLException 查询失败
     */
    public List<RuntimeLogRecord> query(Connection connection, LogQuery query)
            throws SQLException {
        List<RuntimeLogRecord> result = new ArrayList<>();
        String sql = SELECT_COLUMNS + whereClause(query)
                + " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            int index = bindWhere(ps, query, 1);
            ps.setInt(index++, query.limit());
            ps.setInt(index, query.offset());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(new RuntimeLogRecord(rs.getLong(1), rs.getString(2),
                            rs.getString(3)));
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
                "SELECT COUNT(*) FROM runtime_logs" + whereClause(query))) {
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
                "DELETE FROM runtime_logs WHERE timestamp < ?")) {
            ps.setLong(1, beforeEpochMs);
            return ps.executeUpdate();
        }
    }

    /** 清空运行日志表。 */
    public int clear(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM runtime_logs")) {
            return ps.executeUpdate();
        }
    }

    /** 表内总行数（测试/自检辅助）。 */
    public long count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT COUNT(*) FROM runtime_logs");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }

    private static String whereClause(LogQuery query) {
        List<String> conditions = new ArrayList<>();
        if (query.hasFrom()) {
            conditions.add("timestamp >= ?");
        }
        if (query.hasTo()) {
            conditions.add("timestamp <= ?");
        }
        if (query.hasKeyword()) {
            conditions.add("(event_type LIKE ? ESCAPE '\\' OR message LIKE ? ESCAPE '\\')");
        }
        return conditions.isEmpty() ? "" : " WHERE " + String.join(" AND ", conditions);
    }

    private static int bindWhere(PreparedStatement ps, LogQuery query, int start)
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
        }
        return index;
    }
}