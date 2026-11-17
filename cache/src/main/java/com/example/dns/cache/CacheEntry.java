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

public record CacheEntry(DnsResponse response, long expiresAtEpochMs) {

    public boolean isExpired(long nowEpochMs) {
        return nowEpochMs >= expiresAtEpochMs;
    }

    /** 距过期剩余时长（纳秒），供 Caffeine Expiry 计算 per-entry 过期。 */
    public long remainingNanos(long nowEpochMs) {
        long remainingMs = expiresAtEpochMs - nowEpochMs;
        return Math.max(remainingMs, 0) * 1_000_000L;
    }
}