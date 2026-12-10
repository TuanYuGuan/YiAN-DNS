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

/**
 * Top 排行聚合项：名称 + 命中次数。
 *
 * <p>Jackson 序列化为 {@code {"name":"...","value":N}}，即前端 ECharts
 * 直接消费的数组元素形态（{@code topDomains}/{@code topIps}）。</p>
 *
 * @param name  排行维度名（二级域名 / 客户端 IP）
 * @param value 命中次数
 */
public record TopStatItem(String name, long value) {
}