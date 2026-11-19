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

package com.example.dns.metrics.performance;

import java.util.Map;

/**
 * 延迟分位数快照：整体、缓存命中、缓存未命中，以及按上游节点拆分。
 *
 * <p>首页只展示 {@code overall}；其余维度后端持续采集、接口预留，便于后续下钻。</p>
 */
public record LatencySnapshot(
        LatencyPercentiles overall,
        LatencyPercentiles cacheHit,
        LatencyPercentiles cacheMiss,
        Map<String, LatencyPercentiles> upstreams
) {

    public LatencySnapshot {
        overall = overall == null ? LatencyPercentiles.EMPTY : overall;
        cacheHit = cacheHit == null ? LatencyPercentiles.EMPTY : cacheHit;
        cacheMiss = cacheMiss == null ? LatencyPercentiles.EMPTY : cacheMiss;
        upstreams = upstreams == null ? Map.of() : Map.copyOf(upstreams);
    }
}