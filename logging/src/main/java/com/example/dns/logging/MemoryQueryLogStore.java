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

import java.util.concurrent.atomic.AtomicLong;

/**
 * 纯内存存储：仅计数不落盘，用于测试或对持久化无要求的场景。
 */
public final class MemoryQueryLogStore implements QueryLogStore {

    private final AtomicLong count = new AtomicLong();

    @Override
    public void append(QueryLogEntry entry) {
        count.incrementAndGet();
    }

    public long count() {
        return count.get();
    }

    @Override
    public void close() {
    }
}