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
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * AI 疑似 DGA 威胁日志 {@code ai_dga_logs} 表 DAO（纯 JDBC）。
 *
 * <p>与 {@link SlowLogDao} 同一套物理分页口径：{@code WHERE 时间/keyword} +
 * {@code ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?}，COUNT 独立且带时间约束，
 * 不做内存截取。</p>
 */
public final class AiDgaLogDao {

    private static final String INSERT_SQL =
            "INSERT INTO ai_dga_logs (timestamp, client_ip, domain, sld, probability)"
                    + " VALUES (?,?,?,?,?)";
    private static final String SELECT_COLUMNS =
            "SELECT timestamp, client_ip, domain, probability FROM ai_dga_logs";

    private final SldMinuteAggregator sldMinute;

    /** 兼容构造：不物化分钟桶（仅明细；测试/诊断用）。 */
    AiDgaLogDao() {
        this(null);
    }

    /**
     * 生产构造：明细落盘事务内同步物化分钟桶（令牌桶整形）。
     *
     * @param sldMinute 分钟桶聚合器；null 时跳过物化
     */
    AiDgaLogDao(SldMinuteAggregator sldMinute) {
        this.sldMinute = sldMinute;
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
                // 写入时预计算二级域名（eTLD+1），把 O(n²) 的查询期后缀解析挪到一次性的写路径，
                // 使 Top5 聚合退化为纯 GROUP BY 索引扫描（海量数据毫秒级）。
                ps.setString(4, DomainSld.sld(record.domain()));
                ps.setDouble(5, record.probability());
                ps.addBatch();
                bound++;
            }
            if (bound == 0) {
                return 0;
            }
            ps.executeBatch();
            if (sldMinute != null) {
                // 同一事务内物化分钟桶：与明细插入原子提交；令牌桶限流只丢物化桶、不丢明细
                sldMinute.accumulateBatch(connection, records);
            }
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
     * 一组域名在时间窗内的最新恶意概率（查询日志 AI 拦截行回显专用）。
     *
     * <p>真值单源是 {@code ai_dga_logs}（{@code query_logs} 无概率列），本方法把
     * 反查收敛为「当前页域名集合 × 同窗」的定点查询：{@code domain IN (...)} 谓词
     * 下推后按 {@code MAX(id) GROUP BY domain} 每域取最新一条——{@code id} 为
     * AUTOINCREMENT 写入序，单调；返回行数 ≤ 域名集合大小，天然规避
     * 「全窗 LIMIT 截断丢较早命中」的旧缺陷，也不做内存截取。</p>
     *
     * @param connection  只读连接
     * @param fromEpochMs 窗口起点（含）
     * @param toEpochMs   窗口终点（含）
     * @param domains     已归一化的域名列表（重复允许，SQL GROUP BY 收敛）
     * @return 域名 → 最新概率；窗口内无命中行的域名不进 map
     * @throws SQLException 查询失败
     */
    public Map<String, Double> latestProbabilityByDomains(Connection connection, long fromEpochMs,
                                                           long toEpochMs, List<String> domains)
            throws SQLException {
        Map<String, Double> result = new LinkedHashMap<>();
        if (domains == null || domains.isEmpty()) {
            return result;
        }
        String placeholders = String.join(",", Collections.nCopies(domains.size(), "?"));
        String sql = "SELECT domain, probability FROM ai_dga_logs WHERE id IN ("
                + "SELECT MAX(id) FROM ai_dga_logs"
                + " WHERE timestamp >= ? AND timestamp <= ? AND domain IN (" + placeholders + ")"
                + " GROUP BY domain)";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            int index = 1;
            ps.setLong(index++, fromEpochMs);
            ps.setLong(index++, toEpochMs);
            for (String domain : domains) {
                ps.setString(index++, domain);
            }
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.put(rs.getString(1), rs.getDouble(2));
                }
            }
        }
        return result;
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