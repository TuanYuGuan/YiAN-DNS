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
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/**
 * 流量看板「客户端 IP × 小时」物化桶 {@code qlog_hour} 的 DAO（纯 JDBC）。
 *
 * <p>把首页「请求客户端 IP Top5」从「24h 扫 query_logs 明细 GROUP BY」降为
 * 「对小时桶 SUM(cnt)」的时间积分：桶行数 = 小时数 × 活跃客户端数，与明细行数解耦。</p>
 *
 * <p><b>为何用小时桶而非分钟桶</b>：IP 基数可达成千上万，分钟桶在 24h 窗口会膨胀到
 * 百万级；首页本就按小时粒度展示（每小时解析量同为小时桶），小时桶在精度与体积间最优。</p>
 */
final class QueryHourDao {

    /** 小时毫秒。 */
    static final long HOUR_MS = 3_600_000L;
    /** 统计维度：客户端 IP。 */
    static final String TYPE_CLIENT_IP = "client_ip";

    /** 增量 UPSERT：同 (type, ip, hour) 存在则累加本批 delta（batch 内已先行合并）。 */
    static final String UPSERT_SQL = "INSERT INTO qlog_hour (sld_type, sld, hour_ts, cnt)"
            + " VALUES (?, ?, ?, ?)"
            + " ON CONFLICT(sld_type, sld, hour_ts) DO UPDATE SET cnt = cnt + excluded.cnt";

    /** 历史回填：按 (client_ip, 小时) 聚合明细，覆盖式写入保证幂等。 */
    private static final String BACKFILL_SQL =
            "INSERT INTO qlog_hour (sld_type, sld, hour_ts, cnt)"
                    + " SELECT 'client_ip', client_ip, (timestamp / 3600000) * 3600000, COUNT(*)"
                    + " FROM query_logs WHERE client_ip <> ''"
                    + " GROUP BY client_ip, (timestamp / 3600000) * 3600000"
                    + " ON CONFLICT(sld_type, sld, hour_ts) DO UPDATE SET cnt = excluded.cnt";

    QueryHourDao() {
    }

    /**
     * 区间 Top N：对小时桶做 SUM（时间积分），只读桶不扫明细。
     *
     * @param connection 只读连接
     * @param fromHour   起始小时（对齐，含）
     * @param limit      Top N
     * @return 按区间累计次数降序的客户端 IP 榜
     * @throws SQLException 查询失败
     */
    List<QueryLogDao.ClientHit> topClientIps(Connection connection, long fromHour, int limit)
            throws SQLException {
        List<QueryLogDao.ClientHit> hits = new ArrayList<>();
        String sql = "SELECT sld, SUM(cnt) AS total FROM qlog_hour"
                + " WHERE sld_type = ? AND hour_ts >= ?"
                + " GROUP BY sld ORDER BY total DESC, sld ASC LIMIT ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, TYPE_CLIENT_IP);
            ps.setLong(2, fromHour);
            ps.setInt(3, Math.max(1, limit));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    hits.add(new QueryLogDao.ClientHit(rs.getString(1), rs.getLong(2)));
                }
            }
        }
        return hits;
    }

    /**
     * 历史回填：把 query_logs 明细按小时聚合写入 qlog_hour（覆盖式、幂等）。
     *
     * @param connection 写事务连接
     * @return 影响行数
     * @throws SQLException 回填失败
     */
    int backfill(Connection connection) throws SQLException {
        try (Statement st = connection.createStatement()) {
            return st.executeUpdate(BACKFILL_SQL);
        }
    }

    /** 清理早于阈值的小时桶。 */
    int deleteBefore(Connection connection, long cutoffHour) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM qlog_hour WHERE hour_ts < ?")) {
            ps.setLong(1, cutoffHour);
            return ps.executeUpdate();
        }
    }

    /** 清空整表（「清除保存数据」联动）。 */
    int clear(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM qlog_hour")) {
            return ps.executeUpdate();
        }
    }

    /** 表内总行数（诊断/测试）。 */
    long count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT COUNT(*) FROM qlog_hour");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }
}