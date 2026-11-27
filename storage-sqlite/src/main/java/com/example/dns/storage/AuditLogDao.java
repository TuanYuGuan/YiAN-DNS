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
 * 操作日志 {@code audit_logs} 表 DAO（纯 JDBC）。
 * 写经 {@link SqliteStorage} 写锁 + 事务，读经同一把锁串行访问共享连接。
 *
 * <p>v1.1.0-Beta3 起新增 {@code client_ip} 列（旧库由
 * {@link SqliteStorage} 自动 {@code ALTER TABLE} 迁移）；查询支持时间范围、
 * 关键字与后端分页。</p>
 */
public final class AuditLogDao {

    private static final String INSERT_SQL =
            "INSERT INTO audit_logs (timestamp, username, client_ip, action, target, details)"
                    + " VALUES (?,?,?,?,?,?)";

    private static final String SELECT_COLUMNS =
            "SELECT timestamp, username, client_ip, action, target, details FROM audit_logs";

    AuditLogDao() {
    }

    /**
     * 批量插入操作日志。
     *
     * @param connection 事务内连接
     * @param records    待落盘记录（null 元素忽略）
     * @return 实际插入行数
     * @throws SQLException 批量失败（外层事务回滚）
     */
    public int batchInsert(Connection connection, List<AuditLogRecord> records)
            throws SQLException {
        if (records == null || records.isEmpty()) {
            return 0;
        }
        try (PreparedStatement ps = connection.prepareStatement(INSERT_SQL)) {
            int bound = 0;
            for (AuditLogRecord record : records) {
                if (record == null) {
                    continue;
                }
                ps.setLong(1, record.timestampEpochMs());
                ps.setString(2, record.username());
                ps.setString(3, record.clientIp());
                ps.setString(4, record.action());
                ps.setString(5, record.target());
                ps.setString(6, record.details());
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
     * 最近 limit 条操作日志（时间降序，最新在前），供兼容接口使用。
     *
     * @param connection 只读连接
     * @param limit      条数上限
     * @return 降序记录列表
     * @throws SQLException 查询失败
     */
    public List<AuditLogRecord> recent(Connection connection, int limit) throws SQLException {
        List<AuditLogRecord> result = new ArrayList<>();
        if (limit <= 0) {
            return result;
        }
        try (PreparedStatement ps = connection.prepareStatement(SELECT_COLUMNS
                + " ORDER BY timestamp DESC, id DESC LIMIT ?")) {
            ps.setInt(1, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(readRecord(rs));
                }
            }
        }
        return result;
    }

    /**
     * 分页查询操作日志（时间降序）。
     *
     * @param connection 只读连接
     * @param query      时间范围/关键字/分页
     * @return 当前页记录
     * @throws SQLException 查询失败
     */
    public List<AuditLogRecord> query(Connection connection, LogQuery query) throws SQLException {
        List<AuditLogRecord> result = new ArrayList<>();
        String sql = SELECT_COLUMNS + whereClause(query)
                + " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            int index = bindWhere(ps, query, 1);
            ps.setInt(index++, query.limit());
            ps.setInt(index, query.offset());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(readRecord(rs));
                }
            }
        }
        return result;
    }

    /**
     * 统计满足条件的总行数（前端分页 total）。
     *
     * @param connection 只读连接
     * @param query      过滤条件
     * @return 总行数
     * @throws SQLException 查询失败
     */
    public long countMatching(Connection connection, LogQuery query) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT COUNT(*) FROM audit_logs" + whereClause(query))) {
            bindWhere(ps, query, 1);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getLong(1) : 0L;
            }
        }
    }

    /**
     * 删除 timestamp 早于阈值的过期记录（命中时间索引）。
     *
     * @param connection    事务内连接
     * @param beforeEpochMs 毫秒阈值
     * @return 删除行数
     * @throws SQLException 删除失败
     */
    public int deleteBefore(Connection connection, long beforeEpochMs) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM audit_logs WHERE timestamp < ?")) {
            ps.setLong(1, beforeEpochMs);
            return ps.executeUpdate();
        }
    }

    /** 清空操作日志表。 */
    public int clear(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM audit_logs")) {
            return ps.executeUpdate();
        }
    }

    /** 表内总行数（测试/自检辅助）。 */
    public long count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT COUNT(*) FROM audit_logs");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }

    private static AuditLogRecord readRecord(ResultSet rs) throws SQLException {
        return new AuditLogRecord(rs.getLong(1), rs.getString(2), rs.getString(3),
                rs.getString(4), rs.getString(5), rs.getString(6));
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
            conditions.add("(username LIKE ? ESCAPE '\\' OR client_ip LIKE ? ESCAPE '\\'"
                    + " OR action LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\'"
                    + " OR details LIKE ? ESCAPE '\\')");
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
            for (int i = 0; i < 5; i++) {
                ps.setString(index++, like);
            }
        }
        return index;
    }
}