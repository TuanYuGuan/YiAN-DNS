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
 * {@code prediction_meta} KV 表 DAO（纯 JDBC）：预测引擎动态标尺的落盘通道。
 *
 * <p>约定 key（由 dns-proxy 侧 CalibrationEngine 定义使用）：
 * {@code label_max}（当前生效的动态反归一化上界，REAL）、
 * {@code last_calibration_time}（首次冻结/上次滚动校正的 epoch 毫秒）、
 * {@code history_start_time}（小时数据起点 epoch 毫秒，重启续算 72h 冷启动）。</p>
 *
 * <p>写策略：单键 UPSERT {@code INSERT OR REPLACE}；value 恒为 REAL 标量，
 * 时间戳以 double 承载（epoch 毫秒 &lt; 2^53，双精度无损）。
 * 读缺失返回 null——调用方（CalibrationEngine）必须按"首启/数据丢失"路径兜底，
 * 绝不允许把 null 直接当极值使用。</p>
 */
public final class SqlitePredictMetaDao {

    /**
     * 读取单个元数据值。
     *
     * @param connection 只读连接
     * @param key        元数据键
     * @return 值；键不存在返回 null
     */
    public Double read(Connection connection, String key) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT value FROM prediction_meta WHERE key = ?")) {
            ps.setString(1, key);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return rs.getDouble(1);
                }
                return null;
            }
        }
    }

    /**
     * UPSERT 单个元数据值。
     *
     * @param connection 事务内连接
     * @param key        元数据键
     * @param value      标量值（极值或 epoch 毫秒）
     * @param nowEpochMs 写入时间
     * @return 提交行数（恒 1）
     */
    public int upsert(Connection connection, String key, double value, long nowEpochMs)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT OR REPLACE INTO prediction_meta (key, value, updated_at) VALUES (?,?,?)")) {
            ps.setString(1, key);
            ps.setDouble(2, value);
            ps.setLong(3, nowEpochMs);
            return ps.executeUpdate();
        }
    }

    /** 全量读取（诊断/重启批量恢复用）；空表返回空 Map。 */
    public Map<String, Double> readAll(Connection connection) throws SQLException {
        Map<String, Double> result = new LinkedHashMap<>();
        try (PreparedStatement ps = connection
                .prepareStatement("SELECT key, value FROM prediction_meta");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                result.put(rs.getString(1), rs.getDouble(2));
            }
        }
        return result;
    }
}