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

import com.example.dns.logging.QueryLogStats;

import java.util.List;

/**
 * 最近 24 小时查询统计 DTO：请求量/拦截量/缓存命中率/热门域名/拦截域名。
 */
public record QueryStatsDto(
        long total24h,
        long blocked24h,
        long cached24h,
        long nxdomain24h,
        double blockRate24h,
        double cacheHitRate,
        long allTimeTotal,
        long allTimeBlocked,
        long retainedEntries,
        long droppedByBuffer,
        List<TopDomainDto> topDomains,
        List<TopDomainDto> topBlockedDomains
) {
    public QueryStatsDto {
        topDomains = topDomains == null ? List.of() : List.copyOf(topDomains);
        topBlockedDomains = topBlockedDomains == null ? List.of() : List.copyOf(topBlockedDomains);
    }

    public static QueryStatsDto from(QueryLogStats stats) {
        List<TopDomainDto> top = stats.topDomains().stream()
                .map(d -> new TopDomainDto(d.qname(), d.count()))
                .toList();
        List<TopDomainDto> topBlocked = stats.topBlockedDomains().stream()
                .map(d -> new TopDomainDto(d.qname(), d.count()))
                .toList();
        double hitRate = stats.total24h() == 0
                ? 0.0 : (double) stats.cached24h() / stats.total24h();
        return new QueryStatsDto(
                stats.total24h(), stats.blocked24h(), stats.cached24h(), stats.nxdomain24h(),
                stats.blockRate24h(), hitRate, stats.allTimeTotal(), stats.allTimeBlocked(),
                stats.retainedEntries(), stats.droppedByBuffer(), top, topBlocked);
    }

    public record TopDomainDto(String qname, long count) {
    }
}