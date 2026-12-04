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

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * AI 疑似 DGA 威胁日志 {@code ai_dga_logs} 表 DAO（纯 JDBC）。
 *
 * <p>与 {@link SlowLogDao} 同一套物理分页口径：{@code WHERE 时间/keyword} +
 * {@code ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?}，COUNT 独立且带时间约束，
 * 不做内存截取。</p>
 */
public final class AiDgaLogDao {

    private static final String INSERT_SQL =
            "INSERT INTO ai_dga_logs (timestamp, client_ip, domain, probability)"
                    + " VALUES (?,?,?,?)";
    private static final String SELECT_COLUMNS =
            "SELECT timestamp, client_ip, domain, probability FROM ai_dga_logs";

    AiDgaLogDao() {
    }

    /**
     * 批量插入 AI 疑似威胁日志。
     *
     * @param connection 事务内连接
     * @param records    待落盘记录（null 元素忽略）
     * @return 实际插入行数
     * @throws SQLException 批量失败（外层事务回滚）
     */
    public int batchInsert(Connection connection, List<AiDgaLogRecord> records)
            throws SQLException {
        if (records == null || records.isEmpty()) {
            return 0;
        }
        try (PreparedStatement ps = connection.prepareStatement(INSERT_SQL)) {
            int bound = 0;
            for (AiDgaLogRecord record : records) {
                if (record == null) {
                    continue;
                }
                ps.setLong(1, record.timestampEpochMs());
                ps.setString(2, record.clientIp());
                ps.setString(3, record.domain());
                ps.setDouble(4, record.probability());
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
     * 分页查询 AI 疑似威胁日志（时间降序）。
     *
     * @param connection 只读连接
     * @param query      过滤条件
     * @return 当前页记录
     * @throws SQLException 查询失败
     */
    public List<AiDgaLogRecord> query(Connection connection, LogQuery query) throws SQLException {
        List<AiDgaLogRecord> result = new ArrayList<>();
        String sql = SELECT_COLUMNS + whereClause(query)
                + " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            int index = bindWhere(ps, query, 1);
            ps.setInt(index++, query.limit());
            ps.setInt(index, query.offset());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(new AiDgaLogRecord(rs.getLong(1), rs.getString(2),
                            rs.getString(3), rs.getDouble(4)));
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
                "SELECT COUNT(*) FROM ai_dga_logs" + whereClause(query))) {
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
                "DELETE FROM ai_dga_logs WHERE timestamp < ?")) {
            ps.setLong(1, beforeEpochMs);
            return ps.executeUpdate();
        }
    }

    /** 清空 AI 疑似威胁日志表（管理端「清除保存数据」联动）。 */
    public int clear(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM ai_dga_logs")) {
            return ps.executeUpdate();
        }
    }

    /** 表内总行数（测试/诊断辅助）。 */
    public long count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT COUNT(*) FROM ai_dga_logs");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }

    /** WHERE 子句：时间范围 + keyword（匹配 client_ip 或 domain）。 */
    static String whereClause(LogQuery query) {
        List<String> conditions = new ArrayList<>();
        if (query.hasFrom()) {
            conditions.add("timestamp >= ?");
        }
        if (query.hasTo()) {
            conditions.add("timestamp <= ?");
        }
        if (query.hasKeyword()) {
            conditions.add("(client_ip LIKE ? ESCAPE '\\' OR domain LIKE ? ESCAPE '\\')");
        }
        return conditions.isEmpty() ? "" : " WHERE " + String.join(" AND ", conditions);
    }

    /** 与 {@link #whereClause(LogQuery)} 严格同序的占位符绑定。 */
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
        }
        return index;
    }
}