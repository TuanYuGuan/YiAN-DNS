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
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 聚合统计 {@code statistics} 表 DAO（纯 JDBC）。
 * <p>
 * 更新策略：后台快照任务每周期（默认 5 秒）把内存 {@code LongAdder}/{@code AtomicLong}
 * 的<b>当前累计值</b>以 {@code INSERT OR REPLACE}（UPSERT）批量覆盖写入——
 * 天然幂等合并增量，无需在 SQL 端累加，也避免高频 I/O。
 */
public final class StatisticsDao {

    private static final String UPSERT_SQL =
            "INSERT OR REPLACE INTO statistics (metric_name, metric_value, updated_at) VALUES (?,?,?)";

    StatisticsDao() {
    }

    /**
     * 批量 UPSERT 统计值。
     *
     * @param connection 事务内连接
     * @param values     指标名 → 数值（null/空 Map 直接返回 0）
     * @param nowEpochMs 写入时间戳（epoch 毫秒，写同一批统一使用）
     * @return 提交行数
     * @throws SQLException 批量失败（外层事务回滚）
     */
    public int bulkUpsert(Connection connection, Map<String, Double> values, long nowEpochMs)
            throws SQLException {
        if (values == null || values.isEmpty()) {
            return 0;
        }
        try (PreparedStatement ps = connection.prepareStatement(UPSERT_SQL)) {
            int bound = 0;
            for (Map.Entry<String, Double> entry : values.entrySet()) {
                if (entry.getKey() == null || entry.getValue() == null) {
                    continue;
                }
                ps.setString(1, entry.getKey());
                ps.setDouble(2, entry.getValue());
                ps.setLong(3, nowEpochMs);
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
     * 读取全部统计值（重启 seed 用）。
     *
     * @param connection 只读连接
     * @return 指标名 → 数值；空表返回空 Map
     * @throws SQLException 查询失败
     */
    public Map<String, Double> selectAll(Connection connection) throws SQLException {
        Map<String, Double> result = new LinkedHashMap<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT metric_name, metric_value FROM statistics");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                result.put(rs.getString(1), rs.getDouble(2));
            }
        }
        return result;
    }

    /**
     * 删除 updated_at 早于阈值的过期统计行。
     *
     * @param connection    事务内连接
     * @param beforeEpochMs 毫秒阈值
     * @return 删除行数
     * @throws SQLException 删除失败
     */
    public int deleteBefore(Connection connection, long beforeEpochMs) throws SQLException {
        try (PreparedStatement ps =
                     connection.prepareStatement("DELETE FROM statistics WHERE updated_at < ?")) {
            ps.setLong(1, beforeEpochMs);
            return ps.executeUpdate();
        }
    }

    /** 清空统计表（管理端“清除统计数据”联动，防止旧累计值重启后复混）。 */
    public int clear(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM statistics")) {
            return ps.executeUpdate();
        }
    }
}