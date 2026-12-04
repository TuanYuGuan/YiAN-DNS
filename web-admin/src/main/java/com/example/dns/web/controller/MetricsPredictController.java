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

package com.example.dns.web.controller;

import com.example.dns.storage.MetricsPredictDao;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.PredictionSource;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.MetricsPredictDto;
import com.example.dns.web.dto.MetricsPredictHistoryDto;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * MLP 流量趋势预测接口：
 * <ul>
 *   <li>{@code GET /api/v1/metrics/predict}：返回下一小时解析次数预测快照
 *       （由后台每小时推理刷新；本端点零计算、零等待，直读 volatile 内存引用）；</li>
 *   <li>{@code GET /api/v1/metrics/predict/history}：返回最近 24 小时的预测历史
 *       （{@code metrics_prediction} 表同一目标小时取最新一条，供流量看板对比图折线；
 *       目标小时未封口不影响返回——实际量缺位的对齐由前端处理）。</li>
 * </ul>
 * 实时快照响应：{@code {"predictedHourlyCount":1250000,"warning":true,"confidence":0.85}}；
 * 预测引擎尚未产出时 503 PREDICTION_UNAVAILABLE；SQLite 未启用时 history 返回
 * 503 STATS_UNAVAILABLE。
 */
public final class MetricsPredictController {

    /** 预测历史窗口（小时）：看板 24 点口径。 */
    static final long HISTORY_WINDOW_HOURS = 24L;
    private static final long HOUR_MILLIS = 3_600_000L;

    private final PredictionSource predictionSource;
    /** SQLite 持久化门面（预测历史读通道）；null 时 history 端点 503。 */
    private final SqlitePersistenceService persistence;

    /** 兼容构造：不挂 history 端点数据源（装配未启用 SQLite 时同样安全）。 */
    public MetricsPredictController(PredictionSource predictionSource) {
        this(predictionSource, null);
    }

    public MetricsPredictController(PredictionSource predictionSource,
                                    SqlitePersistenceService persistence) {
        this.predictionSource = predictionSource;
        this.persistence = persistence;
    }

    public void register(HttpRouter router) {
        router.get("/api/v1/metrics/predict", this::predict);
        router.get("/api/v1/metrics/predict/history", this::history);
    }

    private void predict(HttpExchange exchange, Map<String, String> query) throws Exception {
        PredictionSource.PredictionView view = predictionSource == null
                ? null : predictionSource.latestPrediction();
        if (view == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("PREDICTION_UNAVAILABLE", "预测引擎尚未产出结果，请稍后重试"));
            return;
        }
        HttpRouter.respondJson(exchange, 200, new MetricsPredictDto(
                view.predictedHourlyCount(), view.warning(), view.confidence()));
    }

    /**
     * 最近 24 小时的预测历史（按目标小时倒序取出后前端按 {@code targetHourBucket}
     * 升序对齐画图）。异常脱敏：只回错误码，细节写本地日志（信息泄露红线）。
     */
    private void history(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("STATS_UNAVAILABLE", "SQLite 持久化未启用，预测历史不可用"));
            return;
        }
        long sinceBucket = openHourBoundary() - HISTORY_WINDOW_HOURS * HOUR_MILLIS;
        try {
            List<MetricsPredictDao.PredictionRow> rows = persistence.recentPredictions(sinceBucket);
            List<MetricsPredictHistoryDto.PredictionPoint> points = new ArrayList<>();
            for (MetricsPredictDao.PredictionRow row : rows) {
                points.add(new MetricsPredictHistoryDto.PredictionPoint(
                        row.predictedAtMs(), row.targetHourBucketMillis(),
                        row.predictedHourlyCount(), row.warning(), row.confidence()));
            }
            HttpRouter.respondJson(exchange, 200, new MetricsPredictHistoryDto(points));
        } catch (Exception e) {
            System.err.println("[ERROR] 预测历史查询失败: " + e);
            HttpRouter.respondJson(exchange, 500,
                    ApiError.of("INTERNAL_ERROR", e.getClass().getSimpleName()));
        }
    }

    /** 当前墙钟开放小时的整点边界（epoch 毫秒）。 */
    private static long openHourBoundary() {
        return System.currentTimeMillis() / HOUR_MILLIS * HOUR_MILLIS;
    }
}