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

package com.example.dns.filter;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/**
 * 过滤引擎统计：总评估、放行、拦截（NXDOMAIN）、重写、按规则组命中计数。
 * 基于 LongAdder + ConcurrentHashMap，高并发下低竞争。
 */
public final class FilterStats {

    private final LongAdder evaluations = new LongAdder();
    private final LongAdder allowed = new LongAdder();
    private final LongAdder blocked = new LongAdder();
    private final LongAdder rewritten = new LongAdder();
    private final ConcurrentHashMap<String, LongAdder> groupHits = new ConcurrentHashMap<>();

    void recordEvaluation() {
        evaluations.increment();
    }

    void recordAllowed() {
        allowed.increment();
    }

    void recordAllowed(String groupId) {
        allowed.increment();
        hitGroup(groupId);
    }

    void recordBlocked(String groupId) {
        blocked.increment();
        hitGroup(groupId);
    }

    void recordRewritten(String groupId) {
        rewritten.increment();
        hitGroup(groupId);
    }

    private void hitGroup(String groupId) {
        if (groupId != null) {
            groupHits.computeIfAbsent(groupId, k -> new LongAdder()).increment();
        }
    }

    public Snapshot snapshot() {
        Map<String, Long> perGroup = new LinkedHashMap<>();
        groupHits.forEach((id, adder) -> perGroup.put(id, adder.sum()));
        return new Snapshot(evaluations.sum(), allowed.sum(), blocked.sum(),
                rewritten.sum(), Map.copyOf(perGroup));
    }

    public record Snapshot(
            long evaluations,
            long allowed,
            long blocked,
            long rewritten,
            Map<String, Long> perGroupHits
    ) {
    }
}