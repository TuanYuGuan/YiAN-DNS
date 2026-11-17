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

package com.example.dns.logging;

import java.util.List;

/**
 * 查询统计快照：最近 24 小时请求量 / 拦截量 / 缓存命中 / NXDOMAIN 与热门域名 TopN。
 * 统计全部来自内存时间桶（24 个小时桶环形滚动），查询 O(24 + N)，不回读磁盘。
 */
public record QueryLogStats(
        long windowStartEpochMs,
        long windowEndEpochMs,
        long total24h,
        long blocked24h,
        long cached24h,
        long nxdomain24h,
        long allTimeTotal,
        long allTimeBlocked,
        long retainedEntries,
        long droppedByBuffer,
        List<TopDomain> topDomains,
        List<TopDomain> topBlockedDomains
) {
    public QueryLogStats {
        topDomains = topDomains == null ? List.of() : List.copyOf(topDomains);
        topBlockedDomains = topBlockedDomains == null ? List.of() : List.copyOf(topBlockedDomains);
    }

    /** 兼容旧 11 参签名（无拦截域名 TopN）。 */
    public QueryLogStats(long windowStartEpochMs, long windowEndEpochMs,
                         long total24h, long blocked24h, long cached24h, long nxdomain24h,
                         long allTimeTotal, long allTimeBlocked, long retainedEntries,
                         long droppedByBuffer, List<TopDomain> topDomains) {
        this(windowStartEpochMs, windowEndEpochMs, total24h, blocked24h, cached24h, nxdomain24h,
                allTimeTotal, allTimeBlocked, retainedEntries, droppedByBuffer, topDomains, List.of());
    }

    public double blockRate24h() {
        return total24h == 0 ? 0.0 : (double) blocked24h / total24h;
    }

    public record TopDomain(String qname, long count) {
    }
}