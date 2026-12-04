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

package com.example.dns.web.dto;

/**
 * MLP 流量趋势预测 REST DTO：字段名与前端契约严格一致（camelCase）。
 *
 * @param predictedHourlyCount 下一小时总解析次数预测（真实量纲，非归一化值）
 * @param warning              是否触发容量预警
 * @param confidence           置信度（0~1 两位小数）
 */
public record MetricsPredictDto(long predictedHourlyCount, boolean warning, double confidence) {
}