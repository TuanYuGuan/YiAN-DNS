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
                    + " matched_rule, blocked, cached, upstream, protocol, answers, cause_type)"
                    + " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)";

    private final QueryHourAggregator queryHour;

    /** 兼容构造：不物化 IP 小时桶（仅明细；测试/诊断用）。 */
    QueryLogDao() {
        this(null);
    }

    /**
     * 生产构造：明细落盘事务内同步物化「客户端 IP × 小时」桶（批量 delta UPSERT）。
     *
     * @param queryHour IP 小时桶聚合器；null 时跳过物化
     */
    QueryLogDao(QueryHourAggregator queryHour) {
        this.queryHour = queryHour;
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
                ps.setString(13, entry.causeType());
                ps.addBatch();
                bound++;
            }
            if (bound == 0) {
                return 0;
            }
            ps.executeBatch();
            if (queryHour != null) {
                // 同一事务内物化 IP 小时桶（batch 内先合并 delta），与明细原子提交
                queryHour.accumulateBatch(connection, entries);
            }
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
                + " blocked, cached, upstream, protocol, answers, cause_type"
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
                            rs.getString(12),
                            rs.getString(13)));
                }
            }
        }
        // SQL 倒序取最近 N 条 → 反转为时间升序供环形缓冲按序回填
        java.util.Collections.reverse(result);
        return result;
    }

    /**
     * 分页解析查询日志（日志看板专用，时间降序，最新在前）。
     *
     * <p>与四表综合日志同一物理分页口径：{@code WHERE 时间范围 [AND keyword]
     * [AND status] [AND reason] ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?}，
     * query_logs 可达百万行，绝不允许全量加载后内存截取。keyword 匹配列沿用早期
     * 「查询日志」页面口径（域名 qname / 客户端 IP 模糊）。status/reason 为展示层
     * 推导列过滤（{@link #statusPredicate}/{@link #reasonPredicate}），谓词与
     * web-admin {@code QueryLogItemDto} 的推导逻辑严格同构，过滤结果与列表页
     * 展示文案一一对应。</p>
     *
     * @param connection 只读连接
     * @param query      时间范围 + 关键字 + status/reason 过滤键 + limit/offset
     * @return 当前页解析日志条目
     * @throws SQLException 查询失败
     */
    public List<QueryLogEntry> queryPage(Connection connection, LogQuery query) throws SQLException {
        List<QueryLogEntry> result = new ArrayList<>();
        String sql = "SELECT timestamp, client_ip, domain, type, rcode, elapsed_ms, matched_rule,"
                + " blocked, cached, upstream, protocol, answers, cause_type"
                + " FROM query_logs" + whereClause(query)
                + " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            int index = bindWhere(ps, query, 1);
            ps.setInt(index++, query.limit());
            ps.setInt(index, query.offset());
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
                            rs.getString(12),
                            rs.getString(13)));
                }
            }
        }
        return result;
    }

    /**
     * 统计满足条件的解析日志总行数（看板分页 total）。
     * 与 {@link #queryPage} 共用 WHERE；调用方（REST 层）必须携带 from 时间约束，
     * 禁止无条件全表 COUNT。
     *
     * @param connection 只读连接
     * @param query      过滤条件（limit/offset 忽略）
     * @return 总行数
     * @throws SQLException 查询失败
     */
    public long countPage(Connection connection, LogQuery query) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT COUNT(*) FROM query_logs" + whereClause(query))) {
            bindWhere(ps, query, 1);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getLong(1) : 0L;
            }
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
            conditions.add("(domain LIKE ? ESCAPE '\\' OR client_ip LIKE ? ESCAPE '\\')");
        }
        if (query.hasStatus()) {
            String predicate = statusPredicate(query.status());
            if (predicate != null) {
                conditions.add(predicate);
            }
        }
        if (query.hasReason()) {
            String predicate = reasonPredicate(query.reason());
            if (predicate != null) {
                conditions.add(predicate);
            }
        }
        return conditions.isEmpty() ? "" : " WHERE " + String.join(" AND ", conditions);
    }

    /**
     * 状态过滤键 → SQL 谓词（常量表达式，无绑定参数）。
     * 与展示层推导 {@code statusOf} 严格同构：BLOCKED 优先看 blocked 列，
     * 其余按 rcode 是否属于 {NOERROR, NXDOMAIN} 二分。
     *
     * @param status 大写状态键（BLOCKED/PROCESSED/ERROR）
     * @return SQL 片段；未知键返回 null（REST 层已校验，此处防御性忽略）
     */
    private static String statusPredicate(String status) {
        return switch (status) {
            case "BLOCKED" -> "blocked = 1";
            case "PROCESSED" ->
                    "blocked = 0 AND IFNULL(rcode,'') IN ('NOERROR','NXDOMAIN')";
            case "ERROR" ->
                    "blocked = 0 AND IFNULL(rcode,'') NOT IN ('NOERROR','NXDOMAIN')";
            default -> null;
        };
    }

    /**
     * 原因过滤键 → SQL 谓词（常量表达式，无绑定参数）。
     * 与展示层推导 {@code reasonOf} 严格同构：blocked 优先 → 缓存 →
     * rcode 异常分支 → upstream 是否为空二分。IFNULL 兜底 NULL 列，
     * 避免三值逻辑导致行同时漏出 UPSTREAM 与 LOCAL 两个分支。
     *
     * @param reason 大写原因键（{@link QueryLogReason} 枚举键）
     * @return SQL 片段；未知键返回 null（REST 层已校验，此处防御性忽略）
     */
    private static String reasonPredicate(String reason) {
        return switch (reason) {
            case "FILTER" -> "blocked = 1";
            case "CACHE" -> "blocked = 0 AND cached = 1";
            case "NXDOMAIN" ->
                    "blocked = 0 AND cached = 0 AND IFNULL(rcode,'') = 'NXDOMAIN'";
            case "UPSTREAM_ERROR" ->
                    "blocked = 0 AND cached = 0 AND IFNULL(rcode,'')"
                            + " IN ('SERVFAIL','UPSTREAM_TIMEOUT','UPSTREAM_FAILURE')";
            case "REFUSED" ->
                    "blocked = 0 AND cached = 0 AND IFNULL(rcode,'') = 'REFUSED'";
            case "PARSE_ERROR" ->
                    "blocked = 0 AND cached = 0 AND IFNULL(rcode,'')"
                            + " IN ('FORMERR','NOTIMP','CACHE_ERROR','INTERNAL_ERROR','ERROR')";
            case "UPSTREAM" ->
                    "blocked = 0 AND cached = 0 AND IFNULL(rcode,'') NOT IN ("
                            + NORMAL_RCODES + ") AND IFNULL(upstream,'') <> ''";
            case "LOCAL" ->
                    "blocked = 0 AND cached = 0 AND IFNULL(rcode,'') NOT IN ("
                            + NORMAL_RCODES + ") AND IFNULL(upstream,'') = ''";
            default -> null;
        };
    }

    /** 推导为「上游解析/本地应答」之外原因的 rcode 集合（与 reasonOf 的 switch 分支一致）。 */
    private static final String NORMAL_RCODES =
            "'NXDOMAIN','SERVFAIL','UPSTREAM_TIMEOUT','UPSTREAM_FAILURE','REFUSED',"
                    + "'FORMERR','NOTIMP','CACHE_ERROR','INTERNAL_ERROR','ERROR'";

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

    /** 单个客户端 IP 在窗口内的请求命中数（流量看板 TOP 榜行）。 */
    public record ClientHit(String clientIp, long hits) {
    }

    /**
     * 时间窗内请求量最高的客户端 IP 聚合（流量看板「请求客户端 IP Top5」专用）。
     *
     * <p>WHERE 强制携带 {@code timestamp >= ?} 时间约束——client_ip 无索引，
     * 聚合走时间索引范围扫描后再 GROUP BY，禁止无条件全表聚合（与 countPage 同红线）。
     * 同 IP 计数并列时按 IP 字典序稳定排序，保证多次刷新榜单不抖动。</p>
     *
     * @param connection    只读连接
     * @param sinceEpochMs  窗口起点（含，epoch 毫秒）
     * @param limit         返回条数上限（≤0 钳为 1）
     * @return 按命中数降序的 IP 榜；空窗口返回空列表
     * @throws SQLException 聚合失败
     */
    public List<ClientHit> topClients(Connection connection, long sinceEpochMs, int limit)
            throws SQLException {
        List<ClientHit> hits = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT client_ip, COUNT(*) AS hit_count FROM query_logs"
                        + " WHERE timestamp >= ? GROUP BY client_ip"
                        + " ORDER BY hit_count DESC, client_ip ASC LIMIT ?")) {
            ps.setLong(1, sinceEpochMs);
            ps.setInt(2, Math.max(1, limit));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    hits.add(new ClientHit(rs.getString(1), rs.getLong(2)));
                }
            }
        }
        return hits;
    }
}