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
import java.sql.Statement;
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
            "INSERT INTO audit_logs (timestamp, username, client_ip, action, target, details,"
                    + " prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)";

    private static final String SELECT_COLUMNS =
            "SELECT timestamp, username, client_ip, action, target, details, prev_hash, hash"
                    + " FROM audit_logs";

    private static final String CHAIN_COLUMNS =
            "SELECT id, timestamp, username, client_ip, action, target, details, prev_hash, hash"
                    + " FROM audit_logs";

    AuditLogDao() {
    }

    /** 审计链行：数据库自增 id + 完整记录（id 用于断裂点定位）。 */
    public record ChainRow(long id, AuditLogRecord record) {
    }

    /** 审计链锚点：first_id/first_hash 为当前可校验链起点，last_hash 为链尾哈希。 */
    public record ChainState(long firstId, String firstHash, String lastHash) {
        public boolean empty() {
            return firstId <= 0 || firstHash == null || firstHash.isBlank();
        }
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
                bindRecord(ps, record);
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
     * 单条插入并返回 SQLite 自增 id（清空操作的自保留记录使用）。
     *
     * @param connection 事务内连接
     * @param record     审计记录
     * @return 新行 id；驱动未返回时返回 -1
     */
    public long insertReturningId(Connection connection, AuditLogRecord record) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(INSERT_SQL,
                Statement.RETURN_GENERATED_KEYS)) {
            bindRecord(ps, record);
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                return keys.next() ? keys.getLong(1) : -1L;
            }
        }
    }

    private static void bindRecord(PreparedStatement ps, AuditLogRecord record) throws SQLException {
        ps.setLong(1, record.timestampEpochMs());
        ps.setString(2, record.username());
        ps.setString(3, record.clientIp());
        ps.setString(4, record.action());
        ps.setString(5, record.target());
        ps.setString(6, record.details());
        ps.setString(7, record.prevHash());
        ps.setString(8, record.hash());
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

    /** 清空操作日志表但保留指定 id 的清空事件记录（合规高危清空使用）。 */
    public int clearExcept(Connection connection, long keepId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM audit_logs WHERE id <> ?")) {
            ps.setLong(1, keepId);
            return ps.executeUpdate();
        }
    }

    /**
     * 按 id 升序读取<b>全部</b>审计记录（B6：不再过滤 prev_hash IS NULL）。
     * <p>verifyChain 需要看到 NULL-prev 行以检测「链激活期间插入的无前驱伪造行」；
     * 历史关闭期合法 NULL 行由 verifyChain 按 id 相对首链行位置区分。</p>
     */
    public List<ChainRow> selectChainAscending(Connection connection) throws SQLException {
        List<ChainRow> rows = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                CHAIN_COLUMNS + " ORDER BY id ASC");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                rows.add(readChainRow(rs));
            }
        }
        return rows;
    }

    /** 当前链最前一条链记录（保留期裁剪后用于更新 first_id/first_hash）。 */
    public ChainRow selectFirstChainRow(Connection connection) throws SQLException {
        return selectChainRow(connection, "ASC");
    }

    /** 当前链最后一条链记录（用于计算链尾哈希）。 */
    public ChainRow selectLastChainRow(Connection connection) throws SQLException {
        return selectChainRow(connection, "DESC");
    }

    private static ChainRow selectChainRow(Connection connection, String direction)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                CHAIN_COLUMNS + " WHERE prev_hash IS NOT NULL ORDER BY id " + direction
                        + " LIMIT 1");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? readChainRow(rs) : null;
        }
    }

    /** 读取链锚点；表无记录时返回全空状态。 */
    public ChainState selectChainState(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT first_id, first_hash, last_hash FROM audit_chain_state WHERE id = 1");
             ResultSet rs = ps.executeQuery()) {
            if (!rs.next()) {
                return new ChainState(0L, "", "");
            }
            return new ChainState(rs.getLong(1), rs.getString(2), rs.getString(3));
        }
    }

    /** 全量覆盖链锚点（清空/裁剪/首次建链时使用）。 */
    public void upsertChainState(Connection connection, long firstId,
                                 String firstHash, String lastHash) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO audit_chain_state (id, first_id, first_hash, last_hash)"
                        + " VALUES (1,?,?,?)"
                        + " ON CONFLICT(id) DO UPDATE SET"
                        + " first_id=excluded.first_id, first_hash=excluded.first_hash,"
                        + " last_hash=excluded.last_hash")) {
            ps.setLong(1, firstId);
            ps.setString(2, firstHash == null ? "" : firstHash);
            ps.setString(3, lastHash == null ? "" : lastHash);
            ps.executeUpdate();
        }
    }

    /** 删除链锚点（关闭合规或旧行为清空时使用）。 */
    public void clearChainState(Connection connection) throws SQLException {
        try (Statement st = connection.createStatement()) {
            st.executeUpdate("DELETE FROM audit_chain_state");
        }
    }

    private static ChainRow readChainRow(ResultSet rs) throws SQLException {
        return new ChainRow(rs.getLong(1), readRecord(rs, 2));
    }

    /** 表内总行数（测试/自检辅助）。 */
    public long count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT COUNT(*) FROM audit_logs");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }

    private static AuditLogRecord readRecord(ResultSet rs) throws SQLException {
        return readRecord(rs, 1);
    }

    private static AuditLogRecord readRecord(ResultSet rs, int start) throws SQLException {
        return new AuditLogRecord(rs.getLong(start), rs.getString(start + 1),
                rs.getString(start + 2), rs.getString(start + 3),
                rs.getString(start + 4), rs.getString(start + 5),
                rs.getString(start + 6), rs.getString(start + 7));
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

    /**
     * P1-9：范围内按 action 聚合计数（月度报告用；SQL 层 GROUP BY，
     * 不带出明细、不堆内存，结果按计数降序）。
     */
    public java.util.LinkedHashMap<String, Long> aggregateByAction(Connection connection,
                                                                   LogQuery query)
            throws SQLException {
        java.util.LinkedHashMap<String, Long> out = new java.util.LinkedHashMap<>();
        String sql = "SELECT action, COUNT(*) AS cnt FROM audit_logs" + whereClause(query)
                + " GROUP BY action ORDER BY cnt DESC";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            bindWhere(ps, query, 1);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.put(rs.getString(1), rs.getLong(2));
                }
            }
        }
        return out;
    }

    /**
     * P1-9：范围内按指定列取 TopN（月度报告用）。
     * <p><b>安全</b>：{@code column} 参与 SQL 拼接，调用方（{@link AuditLogService}）
     * 必须先经白名单校验——DAO 层不做二次信任。</p>
     */
    public List<AggregatedValue> topBy(Connection connection, String column, LogQuery query,
                                       int limit) throws SQLException {
        List<AggregatedValue> out = new ArrayList<>();
        String sql = "SELECT " + column + ", COUNT(*) AS cnt FROM audit_logs" + whereClause(query)
                + " GROUP BY " + column + " ORDER BY cnt DESC, " + column + " ASC LIMIT ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            int next = bindWhere(ps, query, 1);
            ps.setInt(next, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(new AggregatedValue(rs.getString(1), rs.getLong(2)));
                }
            }
        }
        return out;
    }

    /** P1-9 聚合结果行（值 + 计数）。 */
    public record AggregatedValue(String value, long count) {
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