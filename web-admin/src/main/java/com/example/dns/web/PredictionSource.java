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

package com.example.dns.web;

/**
 * 流量趋势预测只读端口：由 dns-proxy 装配侧（{@code TrafficPredictionService}）实现，
 * 通过 {@code WebAdminServer.Builder} 注入——web-admin 不反向依赖 dns-proxy，
 * 与 {@link UpstreamStateResetter} 同款"装配方注入行为"惯例。
 */
public interface PredictionSource {

    /**
     * 最近一次 MLP 预测快照（管理 API 直读内存引用，无锁零等待）。
     *
     * @return 预测视图；引擎尚未产出任何预测时返回 null（API 映射 503）
     */
    PredictionView latestPrediction();

    /**
     * 预测视图（REST 契约字段名与前端下一期画图保持一致）。
     *
     * @param predictedHourlyCount 下一小时总解析次数预测
     * @param warning              是否触发预警
     * @param confidence           置信度（0~1）
     */
    record PredictionView(long predictedHourlyCount, boolean warning, double confidence) {
    }
}