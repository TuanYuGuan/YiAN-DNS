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
 * 滑动窗口聚合「分钟桶」物化表 {@code sld_minute} 的 DAO（纯 JDBC）。
 *
 * <p>把「按对象 + 分钟」的计数增量物化为一行（{@code sld_type,sld,minute_ts -> cnt}）：
 * <ul>
 *   <li>实时写：{@link #UPSERT_SQL} 在明细事务内 {@code UPSERT}（{@code cnt=cnt+1}）；</li>
 *   <li>区间读：对分钟桶 {@code SUM(cnt)}（时间积分后做差分），{@code GROUP BY sld}
 *       取 Top N，不再扫描海量明细；</li>
 *   <li>回填：把历史 {@code ai_dga_logs} 一条 SQL 聚合写入（覆盖式 {@code excluded.cnt}，
 *       幂等，重复执行不翻倍）；</li>
 *   <li>清理：按 {@code minute_ts} 删除过期桶。</li>
 * </ul></p>
 */
final class SldMinuteDao {

    /** 分钟毫秒。 */
    static final long MINUTE_MS = 60_000L;

    /** 实时 UPSERT：同 (type, sld, minute) 行存在则累加计数（O(1) 写放大）。 */
    static final String UPSERT_SQL = "INSERT INTO sld_minute (sld_type, sld, minute_ts, cnt)"
            + " VALUES (?, ?, ?, 1)"
            + " ON CONFLICT(sld_type, sld, minute_ts) DO UPDATE SET cnt = cnt + 1";

    /** 历史回填（域名）：按 (sld, 分钟) 聚合明细，覆盖式写入保证幂等。 */
    private static final String BACKFILL_DOMAIN_SQL =
            "INSERT INTO sld_minute (sld_type, sld, minute_ts, cnt)"
                    + " SELECT 'domain', sld, (timestamp / 60000) * 60000, COUNT(*)"
                    + " FROM ai_dga_logs WHERE sld <> ''"
                    + " GROUP BY sld, (timestamp / 60000) * 60000"
                    + " ON CONFLICT(sld_type, sld, minute_ts) DO UPDATE SET cnt = excluded.cnt";

    /** 历史回填（客户端 IP）：同上口径。 */
    private static final String BACKFILL_IP_SQL =
            "INSERT INTO sld_minute (sld_type, sld, minute_ts, cnt)"
                    + " SELECT 'ip', client_ip, (timestamp / 60000) * 60000, COUNT(*)"
                    + " FROM ai_dga_logs WHERE client_ip <> ''"
                    + " GROUP BY client_ip, (timestamp / 60000) * 60000"
                    + " ON CONFLICT(sld_type, sld, minute_ts) DO UPDATE SET cnt = excluded.cnt";

    SldMinuteDao() {
    }

    /**
     * 区间 Top N：对分钟桶做时间积分（SUM），等价于「前缀和区间差分」，只扫桶不扫明细。
     *
     * @param connection 只读连接
     * @param sldType    统计类型（domain / ip）
     * @param fromMinute 起始分钟（对齐，含）
     * @param toMinute   结束分钟（对齐，含）
     * @param limit      Top N
     * @return 按区间累计次数降序的排行
     * @throws SQLException 查询失败
     */
    List<TopStatItem> top(Connection connection, String sldType, long fromMinute, long toMinute,
                          int limit) throws SQLException {
        List<TopStatItem> result = new ArrayList<>();
        String sql = "SELECT sld, SUM(cnt) AS total FROM sld_minute"
                + " WHERE sld_type = ? AND minute_ts >= ? AND minute_ts <= ?"
                + " GROUP BY sld ORDER BY total DESC, sld ASC LIMIT ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, sldType);
            ps.setLong(2, fromMinute);
            ps.setLong(3, toMinute);
            ps.setInt(4, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(new TopStatItem(rs.getString(1), rs.getLong(2)));
                }
            }
        }
        return result;
    }

    /**
     * 历史回填：把 {@code ai_dga_logs} 全量明细按分钟聚合写入 {@code sld_minute}。
     *
     * @param connection 写事务连接
     * @return 影响行数（domain + ip 两条聚合写入之和，仅供日志/测试观测）
     * @throws SQLException 回填失败
     */
    int backfill(Connection connection) throws SQLException {
        int affected = 0;
        try (java.sql.Statement st = connection.createStatement()) {
            affected += st.executeUpdate(BACKFILL_DOMAIN_SQL);
            affected += st.executeUpdate(BACKFILL_IP_SQL);
        }
        return affected;
    }

    /**
     * 清理早于阈值的分钟桶。
     *
     * @param connection 写事务连接
     * @param cutoffMinute 分钟对齐阈值（早于该值删除）
     * @return 删除行数
     * @throws SQLException 删除失败
     */
    int deleteBefore(Connection connection, long cutoffMinute) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM sld_minute WHERE minute_ts < ?")) {
            ps.setLong(1, cutoffMinute);
            return ps.executeUpdate();
        }
    }

    /** 清空整表（管理端「清除保存数据」联动，避免旧 Top5 残留）。 */
    int clear(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM sld_minute")) {
            return ps.executeUpdate();
        }
    }

    /** 表内总行数（诊断/测试）。 */
    long count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT COUNT(*) FROM sld_minute");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }
}