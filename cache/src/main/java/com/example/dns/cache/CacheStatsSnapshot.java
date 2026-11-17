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

package com.example.dns.cache;

/**
 * 缓存运行统计快照：命中/未命中/淘汰/容量与命中率。
 */
public record CacheStatsSnapshot(
        long hits,
        long misses,
        long evictions,
        long size
) {

    public static final CacheStatsSnapshot EMPTY = new CacheStatsSnapshot(0, 0, 0, 0);

    public double hitRate() {
        long total = hits + misses;
        return total == 0 ? 0.0 : (double) hits / total;
    }

    @Override
    public String toString() {
        return "CacheStats{hits=" + hits + ", misses=" + misses
                + ", evictions=" + evictions + ", size=" + size
                + ", hitRate=" + String.format("%.2f%%", hitRate() * 100) + "}";
    }
}