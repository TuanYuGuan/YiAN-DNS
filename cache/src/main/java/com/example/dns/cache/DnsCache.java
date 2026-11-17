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

import com.example.dns.api.DnsResponse;

public interface DnsCache {

    DnsResponse get(String key);

    void put(String key, DnsResponse response, long ttlSeconds);

    void evict(String key);

    void clear();

    long size();

    /** 命中/未命中统计快照；未实现统计的缓存返回 {@link CacheStatsSnapshot#EMPTY}。 */
    default CacheStatsSnapshot stats() {
        return CacheStatsSnapshot.EMPTY;
    }
}