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
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * 解析日志 {@code query_logs} 表 DAO（纯 JDBC，无 ORM）。
 * 所有写方法接收 {@link SqliteStorage#executeWrite} 事务内的连接，
 * 读方法接收 {@link SqliteStorage#executeRead} 锁内的连接——本类自身不做并发保护，
 * 由 SqliteStorage 的写锁统一串行化。
 */
public final class QueryLogDao {

    private static final String INSERT_SQL =
            "INSERT INTO query_logs (timestamp, client_ip, domain, type, rcode, elapsed_ms,"
                    + " matched_rule, blocked, cached, upstream, protocol, answers)"
                    + " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)";

    QueryLogDao() {
    }

    /**
     * 批量插入（单事务 addBatch/executeBatch），返回插入行数。
     *
     * @param connection 事务内连接
     * @param entries    待落盘条目（null 元素忽略）
     * @return 实际插入行数
     * @throws SQLException 批量写入失败（整个事务由外层回滚）
     */
    public int batchInsert(Connection connection, List<QueryLogEntry> entries) throws SQLException {
        if (entries == null || entries.isEmpty()) {
            return 0;
        }
        try (PreparedStatement ps = connection.prepareStatement(INSERT_SQL)) {
            int bound = 0;
            for (QueryLogEntry entry : entries) {
                if (entry == null) {
                    continue;
                }
                ps.setLong(1, entry.timestampEpochMs());
                ps.setString(2, entry.clientAddress());
                ps.setString(3, entry.qname());
                ps.setString(4, entry.qtype());
                ps.setString(5, entry.rcode());
                ps.setLong(6, entry.elapsedMs());
                ps.setString(7, entry.matchedRule());
                ps.setInt(8, entry.blocked() ? 1 : 0);
                ps.setInt(9, entry.fromCache() ? 1 : 0);
                ps.setString(10, entry.upstream());
                ps.setString(11, entry.protocol());
                ps.setString(12, entry.answers());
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
     * 读取最近 limit 条（结果按时间升序，可直接用于 {@code QueryLogService.bootstrap} 回填）。
     *
     * @param connection 只读连接
     * @param limit      条数上限，非正数返回空列表
     * @return 时间升序的条目列表
     * @throws SQLException 查询失败
     */
    public List<QueryLogEntry> recent(Connection connection, int limit) throws SQLException {
        if (limit <= 0) {
            return List.of();
        }
        List<QueryLogEntry> result = new ArrayList<>(limit);
        String sql = "SELECT timestamp, client_ip, domain, type, rcode, elapsed_ms, matched_rule,"
                + " blocked, cached, upstream, protocol, answers"
                + " FROM query_logs ORDER BY timestamp DESC, id DESC LIMIT ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setInt(1, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(new QueryLogEntry(
                            rs.getLong(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getString(4),
                            rs.getString(5),
                            rs.getInt(8) != 0,
                            rs.getInt(9) != 0,
                            rs.getString(10),
                            rs.getLong(6),
                            rs.getString(7),
                            rs.getString(11),
                            rs.getString(12)));
                }
            }
        }
        // SQL 倒序取最近 N 条 → 反转为时间升序供环形缓冲按序回填
        java.util.Collections.reverse(result);
        return result;
    }

    /**
     * 删除早于阈值的过期行（保留时长清理任务调用，命中 timestamp 索引）。
     *
     * @param connection    事务内连接
     * @param beforeEpochMs 毫秒阈值，timestamp 小于该值的行删除
     * @return 删除行数
     * @throws SQLException 删除失败
     */
    public int deleteBefore(Connection connection, long beforeEpochMs) throws SQLException {
        try (PreparedStatement ps =
                     connection.prepareStatement("DELETE FROM query_logs WHERE timestamp < ?")) {
            ps.setLong(1, beforeEpochMs);
            return ps.executeUpdate();
        }
    }

    /** 清空整表（管理端“清除保存数据”联动）。 */
    public int clear(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM query_logs")) {
            return ps.executeUpdate();
        }
    }

    /** 表内总行数（自检/测试辅助）。 */
    public long count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT COUNT(*) FROM query_logs");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }
}