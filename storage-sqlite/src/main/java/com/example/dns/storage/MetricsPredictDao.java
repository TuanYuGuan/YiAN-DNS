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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * MLP 流量预测两表的纯 JDBC DAO。
 *
 * <p>{@code metrics_hourly_traffic}：每个已封口自然小时的总解析次数
 * （hour_bucket 为整点对齐 epoch 毫秒，UPSERT 幂等——整点封账与管理端回填共用）；
 * 低谷期在线学习的训练集、重启环形缓冲 seed 都从这里读。</p>
 *
 * <p>{@code metrics_prediction}：每次推理的预测结果（下一期前端画图数据源），
 * 只增不改；置信度估算用 {@link #sealedPredictionPairs} 做
 * 「同一目标小时取最新一条预测 vs 实际封口流量」的配对查询。</p>
 *
 * <p>与其余 Dao 一致：方法只接收 {@link SqliteStorage} 交付的连接，自身不加锁——
 * 串行化由存储层的 ReentrantLock + 事务保证。</p>
 */
public final class MetricsPredictDao {

    public MetricsPredictDao() {
    }

    /**
     * UPSERT 一个已封口小时的总解析次数。
     *
     * @param connection      事务内连接
     * @param hourBucketMillis 整点对齐 epoch 毫秒（{@code nowMs / 3_600_000 * 3_600_000}）
     * @param queryCount      该小时总解析次数（非负）
     * @param nowEpochMs      写入时间
     * @return 提交行数（恒 1）
     */
    public int upsertHourTraffic(Connection connection, long hourBucketMillis,
                                 long queryCount, long nowEpochMs) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT OR REPLACE INTO metrics_hourly_traffic"
                        + " (hour_bucket, query_count, updated_at) VALUES (?,?,?)")) {
            ps.setLong(1, hourBucketMillis);
            ps.setLong(2, queryCount);
            ps.setLong(3, nowEpochMs);
            return ps.executeUpdate();
        }
    }

    /**
     * 读取时间窗内全部小时流量（升序）。
     *
     * @param connection 只读连接
     * @param fromBucketMillisInclusive 起始整点毫秒（含）
     * @return 整点毫秒 → 解析次数；空窗口返回空 Map
     */
    public Map<Long, Long> loadHourTrafficSince(Connection connection, long fromBucketMillisInclusive)
            throws SQLException {
        Map<Long, Long> result = new LinkedHashMap<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT hour_bucket, query_count FROM metrics_hourly_traffic"
                        + " WHERE hour_bucket >= ? ORDER BY hour_bucket ASC")) {
            ps.setLong(1, fromBucketMillisInclusive);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.put(rs.getLong(1), rs.getLong(2));
                }
            }
        }
        return result;
    }

    /**
     * 追加一条预测结果行（只增）。
     *
     * @param connection        事务内连接
     * @param predictedAtMs     推理发生时间（epoch 毫秒）
     * @param targetHourBucketMillis 预测目标整点桶
     * @param predictedHourlyCount    预测的小时解析次数（反归一化值，非负）
     * @param warning           预警判定
     * @param confidence        置信度（0~1）
     * @param modelVersion      产生该预测的模型标识（诊断/追溯）
     * @return 提交行数（恒 1）
     */
    public int insertPrediction(Connection connection, long predictedAtMs, long targetHourBucketMillis,
                                long predictedHourlyCount, boolean warning, double confidence,
                                String modelVersion) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO metrics_prediction (predicted_at_ms, target_hour_bucket,"
                        + " predicted_hourly_count, warning, confidence, model_version)"
                        + " VALUES (?,?,?,?,?,?)")) {
            ps.setLong(1, predictedAtMs);
            ps.setLong(2, targetHourBucketMillis);
            ps.setLong(3, predictedHourlyCount);
            ps.setInt(4, warning ? 1 : 0);
            ps.setDouble(5, confidence);
            ps.setString(6, modelVersion == null ? "" : modelVersion);
            return ps.executeUpdate();
        }
    }

    /** 一条「历史预测 vs 实际封口流量」配对样本。 */
    public record PredictionPair(long predictedCount, long actualCount) {
    }

    /** 小时流量窗口聚合结果：行数 + 窗口内峰值 + 窗口内均值（rows=0 时两者无意义，调用方须先查 rows）。 */
    public record HourAggregate(long rows, double maxCount, double meanCount) {
    }

    /**
     * 对 {@code fromBucketMillisInclusive}（含）以来的封口小时流量做单遍聚合
     * （COUNT/MAX/AVG 一条 SQL，SQLite 索引 {@code hour_bucket} 主键范围扫描）。
     * 冷启动 72h Peak 与滚动 7d Mean 共用本查询——时间对齐一律以库内封口桶为准，
     * 不依赖任何内存环形缓冲（重启不丢）。
     *
     * @param connection 只读连接
     * @param fromBucketMillisInclusive 起始整点毫秒（含）
     * @return 窗口聚合；空窗口 rows=0、max/mean=0
     */
    public HourAggregate selectHourAggregateSince(Connection connection, long fromBucketMillisInclusive)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT COUNT(*), COALESCE(MAX(query_count), 0), COALESCE(AVG(query_count), 0)"
                        + " FROM metrics_hourly_traffic WHERE hour_bucket >= ?")) {
            ps.setLong(1, fromBucketMillisInclusive);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return new HourAggregate(0L, 0.0, 0.0);
                }
                return new HourAggregate(rs.getLong(1), rs.getDouble(2), rs.getDouble(3));
            }
        }
    }

    /**
     * 目标小时已封口（实际流量已写入 {@code metrics_hourly_traffic}）的预测配对，
     * 按目标小时倒序；同一目标小时只取最新一条预测（ID 最大）。
     *
     * @param connection                     只读连接
     * @param targetHourStrictlyBeforeMillis 上界（开区间）：当前开放小时起点
     * @param limit                          最大配对数
     * @return 预测/实际配对；不足样本的旧预测不会出现在此（JOIN 自然过滤）
     */
    public List<PredictionPair> sealedPredictionPairs(Connection connection,
                                                      long targetHourStrictlyBeforeMillis,
                                                      int limit) throws SQLException {
        List<PredictionPair> pairs = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT p.predicted_hourly_count, t.query_count FROM metrics_prediction p"
                        + " JOIN metrics_hourly_traffic t ON t.hour_bucket = p.target_hour_bucket"
                        + " WHERE p.target_hour_bucket < ? AND p.id ="
                        + " (SELECT MAX(p2.id) FROM metrics_prediction p2"
                        + "  WHERE p2.target_hour_bucket = p.target_hour_bucket)"
                        + " ORDER BY p.target_hour_bucket DESC LIMIT ?")) {
            ps.setLong(1, targetHourStrictlyBeforeMillis);
            ps.setInt(2, Math.max(1, limit));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    pairs.add(new PredictionPair(rs.getLong(1), rs.getLong(2)));
                }
            }
        }
        return pairs;
    }

    /** 删除早于阈值的小时流量行（保留期清理）。 */
    public int deleteHourTrafficBefore(Connection connection, long beforeBucketMillis)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM metrics_hourly_traffic WHERE hour_bucket < ?")) {
            ps.setLong(1, beforeBucketMillis);
            return ps.executeUpdate();
        }
    }

    /** 删除早于阈值的预测行（保留期清理）。 */
    public int deletePredictionsBefore(Connection connection, long beforeMs) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM metrics_prediction WHERE predicted_at_ms < ?")) {
            ps.setLong(1, beforeMs);
            return ps.executeUpdate();
        }
    }

    /** 预测表行数（诊断/测试）。 */
    public long countPredictions(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection
                .prepareStatement("SELECT COUNT(*) FROM metrics_prediction");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }

    /** 一条预测历史行（流量看板对比图数据源；时间口径为整点 epoch 毫秒）。 */
    public record PredictionRow(long predictedAtMs, long targetHourBucketMillis,
                                long predictedHourlyCount, boolean warning, double confidence) {
    }

    /**
     * 目标小时 ≥ 下界的预测历史，同一目标小时只取最新一条（ID 最大）。
     *
     * <p>与 {@link #sealedPredictionPairs} 的差别：不 JOIN 实际流量——
     * 最新一条预测的目标小时往往尚未封口，看板需要在服务层做"实际量缺位"的对齐语义
     * （柱子缺失/补 0 由前端决定），SQL 层不得借 INNER JOIN 静默丢点。</p>
     *
     * @param connection              只读连接
     * @param sinceTargetBucketMillis 目标小时下界（含，整点 epoch 毫秒）
     * @param limit                   返回条数上限（≤0 钳为 1）
     * @return 按目标小时倒序的预测历史
     * @throws SQLException 查询失败
     */
    public List<PredictionRow> recentPredictions(Connection connection,
                                                 long sinceTargetBucketMillis,
                                                 int limit) throws SQLException {
        List<PredictionRow> rows = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT predicted_at_ms, target_hour_bucket, predicted_hourly_count,"
                        + " warning, confidence FROM metrics_prediction"
                        + " WHERE target_hour_bucket >= ? AND id ="
                        + " (SELECT MAX(p2.id) FROM metrics_prediction p2"
                        + "  WHERE p2.target_hour_bucket = metrics_prediction.target_hour_bucket)"
                        + " ORDER BY target_hour_bucket DESC LIMIT ?")) {
            ps.setLong(1, sinceTargetBucketMillis);
            ps.setInt(2, Math.max(1, limit));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.add(new PredictionRow(rs.getLong(1), rs.getLong(2), rs.getLong(3),
                            rs.getInt(4) == 1, rs.getDouble(5)));
                }
            }
        }
        return rows;
    }
}