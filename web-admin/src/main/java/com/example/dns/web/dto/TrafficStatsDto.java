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
 * {@code GET /api/v1/stats} 响应体：流量看板左右双卡的单次取数载体。
 *
 * @param hourlyTraffic 最近 24 小时封口小时总解析量（按整点毫秒升序）
 * @param topClients    最近 24 小时请求量最高的客户端 IP（按命中数降序，默认 5 条）
 */
public record TrafficStatsDto(List<HourPoint> hourlyTraffic, List<ClientTop> topClients) {

    /**
     * @param hourBucket 整点对齐 epoch 毫秒（前端 X 轴与预测历史对齐键）
     * @param queryCount 该小时总解析次数
     */
    public record HourPoint(long hourBucket, long queryCount) {
    }

    /**
     * @param clientIp 客户端 IP（IPv6 全量原文，截断显示由前端处理）
     * @param hits     窗口内请求次数
     */
    public record ClientTop(String clientIp, long hits) {
    }
}