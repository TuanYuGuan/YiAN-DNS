/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web.dto;

import java.util.List;

/**
 * {@code GET /api/v1/metrics/predict/history} 响应体：最近 24 小时 MLP 预测历史。
 *
 * @param points 按目标小时倒序的预测点（同一目标小时仅最新一条）
 */
public record MetricsPredictHistoryDto(List<PredictionPoint> points) {

    /**
     * @param predictedAtMs        该次推理发生时间（epoch 毫秒）
     * @param targetHourBucket     预测目标整点桶（epoch 毫秒；前端与真实量 hourBucket 对齐键）
     * @param predictedHourlyCount 预测的小时解析次数（反归一化真实量纲）
     * @param warning              该次预测是否触发预警
     * @param confidence           该次预测置信度（0~1）
     */
    public record PredictionPoint(long predictedAtMs, long targetHourBucket,
                                  long predictedHourlyCount, boolean warning, double confidence) {
    }
}