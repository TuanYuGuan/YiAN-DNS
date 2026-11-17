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

package com.example.dns.metrics;

public interface MetricsRegistry {

    void incrementCounter(String name, String... tags);

    void recordLatency(String name, long millis);

    /** 带标签的时延记录：默认忽略标签，按名称记录（实现可覆盖以支持按维度聚合）。 */
    default void recordLatency(String name, long millis, String... tags) {
        recordLatency(name, millis);
    }

    long getCounterValue(String name);
}