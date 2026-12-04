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

package com.example.dns.proxy.predict;

import com.example.dns.storage.MetricsPredictDao;
import com.example.dns.storage.SqlitePredictMetaDao;
import com.example.dns.storage.SqliteStorage;

import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@link PredictionStore}、{@link MlpRetrainingScheduler.TrainingDataLoader}
 * 与 {@link CalibrationEngine.CalibrationSource} 的 SQLite 实现：桥接 dns-proxy
 * 预测引擎与 storage-sqlite 模块（{@code SqliteStorage.executeWrite/Read}，
 * 连接级 ReentrantLock 串行化，热路径零接触）。
 *
 * <p>时间口径转换集中在本类：引擎侧统一使用 epoch 小时编号，
 * 库侧 {@code metrics_hourly_traffic.hour_bucket} 存整点对齐 epoch 毫秒（供前端画图直用）。</p>
 *
 * <p>失败语义：写失败抛运行时异常由调用方日志降级（采集器/服务均已 catch RuntimeException）；
 * 读失败返回 null/空——置信度自动落回冷启动默认值，训练自动跳过，校准沿用上次成功极值，
 * 绝不反噬主链路。</p>
 */
public final class SqlitePredictionAdapter
        implements PredictionStore, MlpRetrainingScheduler.TrainingDataLoader,
        CalibrationEngine.CalibrationSource {

    /** 小时编号 → 整点 epoch 毫秒的换算基数。 */
    public static final long HOUR_MILLIS = 3_600_000L;
    /** 置信度配对样本读取上限。 */
    public static final int CONFIDENCE_PAIR_LIMIT = 48;

    private final SqliteStorage storage;
    private final MetricsPredictDao dao;
    private final SqlitePredictMetaDao metaDao;
    private final String modelVersion;

    public SqlitePredictionAdapter(SqliteStorage storage, MetricsPredictDao dao) {
        this(storage, dao, new SqlitePredictMetaDao(), "mlp-7-16-1/qps_mlp.json");
    }

    public SqlitePredictionAdapter(SqliteStorage storage, MetricsPredictDao dao,
                                   SqlitePredictMetaDao metaDao, String modelVersion) {
        if (storage == null || dao == null || metaDao == null) {
            throw new IllegalArgumentException("storage, dao and metaDao are required");
        }
        this.storage = storage;
        this.dao = dao;
        this.metaDao = metaDao;
        this.modelVersion = modelVersion;
    }

    @Override
    public void saveHourTraffic(long sealedHour, long sealedCount) {
        long bucketMillis = sealedHour * HOUR_MILLIS;
        try {
            storage.executeWrite(connection ->
                    dao.upsertHourTraffic(connection, bucketMillis, sealedCount,
                            System.currentTimeMillis()));
        } catch (SQLException | RuntimeException e) {
            throw new IllegalStateException("小时流量落库失败: " + e.getMessage(), e);
        }
    }

    @Override
    public void savePrediction(long predictedAtMs, long targetHour, long predictedCount,
                               boolean warning, double confidence) {
        long bucketMillis = targetHour * HOUR_MILLIS;
        try {
            storage.executeWrite(connection ->
                    dao.insertPrediction(connection, predictedAtMs, bucketMillis, predictedCount,
                            warning, confidence, modelVersion));
        } catch (SQLException | RuntimeException e) {
            throw new IllegalStateException("预测结果落库失败: " + e.getMessage(), e);
        }
    }

    @Override
    public Map<Long, Long> loadHourTrafficSince(long sinceHour) {
        long sinceBucket = sinceHour * HOUR_MILLIS;
        try {
            Map<Long, Long> byBucketMillis = storage.executeRead(connection ->
                    dao.loadHourTrafficSince(connection, sinceBucket));
            Map<Long, Long> byHour = new LinkedHashMap<>();
            for (Map.Entry<Long, Long> entry : byBucketMillis.entrySet()) {
                byHour.put(entry.getKey() / HOUR_MILLIS, entry.getValue());
            }
            return byHour;
        } catch (SQLException | RuntimeException e) {
            System.err.println("[WARN] 历史小时流量读取失败（seed/训练自动跳过）: " + e.getMessage());
            return null;
        }
    }

    @Override
    public Double recentConfidence() {
        try {
            long openBoundary = System.currentTimeMillis() / HOUR_MILLIS * HOUR_MILLIS;
            List<MetricsPredictDao.PredictionPair> pairs = storage.executeRead(connection ->
                    dao.sealedPredictionPairs(connection, openBoundary, CONFIDENCE_PAIR_LIMIT));
            if (pairs.size() < TrafficPredictionService.MIN_CONFIDENCE_SAMPLES) {
                return null;
            }
            double sumApe = 0.0;
            for (MetricsPredictDao.PredictionPair pair : pairs) {
                double actual = Math.max(pair.actualCount(), 1.0);
                double ape = Math.abs(pair.predictedCount() - pair.actualCount()) / actual;
                sumApe += ape;
            }
            double mape = sumApe / pairs.size();
            double confidence = 1.0 - mape;
            if (confidence < 0.5) {
                confidence = 0.5;
            } else if (confidence > 0.99) {
                confidence = 0.99;
            }
            return Math.round(confidence * 100.0) / 100.0;
        } catch (SQLException | RuntimeException e) {
            System.err.println("[WARN] 置信度配对读取失败（按冷启动默认值）: " + e.getMessage());
            return null;
        }
    }

    // ================= CalibrationEngine.CalibrationSource =================

    @Override
    public CalibrationEngine.MetricsPredictView aggregateHourTrafficSince(long sinceHour) {
        long sinceBucket = sinceHour * HOUR_MILLIS;
        try {
            MetricsPredictDao.HourAggregate agg = storage.executeRead(connection ->
                    dao.selectHourAggregateSince(connection, sinceBucket));
            if (agg == null || agg.rows() <= 0) {
                return new CalibrationEngine.MetricsPredictView(0, 0.0, 0.0);
            }
            return new CalibrationEngine.MetricsPredictView(agg.rows(), agg.maxCount(),
                    agg.meanCount());
        } catch (SQLException | RuntimeException e) {
            System.err.println("[WARN] 校准聚合查询失败（引擎将沿用上次极值）: " + e.getMessage());
            return null;
        }
    }

    @Override
    public Double readMeta(String key) {
        try {
            return storage.executeRead(connection -> metaDao.read(connection, key));
        } catch (SQLException | RuntimeException e) {
            System.err.println("[WARN] 校准元数据读取失败(" + key + "): " + e.getMessage());
            return null;
        }
    }

    /**
     * 元数据写失败不外抛——prediction_meta 是"重启恢复"通道而非在线状态本身：
     * CalibrationEngine 的 AtomicReference 已是本进程事实源，写库失败记 WARN 即可，
     * 绝不允许存储抖动反噬标尺替换链路（需求"落盘持久化"尽力而为 + 内存强一致）。
     */
    @Override
    public void writeMeta(String key, double value, long nowMs) {
        try {
            storage.executeWrite(connection -> metaDao.upsert(connection, key, value, nowMs));
        } catch (SQLException | RuntimeException e) {
            System.err.println("[WARN] 校准元数据落盘失败(" + key + "，内存状态仍有效): "
                    + e.getMessage());
        }
    }
}