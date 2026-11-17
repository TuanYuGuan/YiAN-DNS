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

package com.example.dns.upstream.selector;

import com.example.dns.api.DnsRequest;
import com.example.dns.upstream.UpstreamCandidate;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 优先级策略：priority 升序分组（数值小者优先）；
 * 同组内轮询，仅当当前组全部熔断才降级到下一优先级组。
 */
public final class PrioritySelector implements UpstreamSelector {

    private final List<List<UpstreamCandidate>> groups;
    private final AtomicInteger cursor = new AtomicInteger();

    public PrioritySelector(List<UpstreamCandidate> candidates) {
        if (candidates == null || candidates.isEmpty()) {
            throw new IllegalArgumentException("candidates 不能为空");
        }
        List<UpstreamCandidate> sorted = candidates.stream()
                .sorted(Comparator.comparingInt(c -> c.endpoint().priority()))
                .toList();
        List<List<UpstreamCandidate>> groups = new ArrayList<>();
        List<UpstreamCandidate> current = new ArrayList<>();
        int currentPriority = sorted.get(0).endpoint().priority();
        for (UpstreamCandidate candidate : sorted) {
            if (candidate.endpoint().priority() != currentPriority) {
                groups.add(List.copyOf(current));
                current = new ArrayList<>();
                currentPriority = candidate.endpoint().priority();
            }
            current.add(candidate);
        }
        groups.add(List.copyOf(current));
        this.groups = List.copyOf(groups);
    }

    @Override
    public List<UpstreamCandidate> candidates(DnsRequest request) {
        List<UpstreamCandidate> result = new ArrayList<>();
        List<UpstreamCandidate> degradedTail = new ArrayList<>();
        for (List<UpstreamCandidate> group : groups) {
            int size = group.size();
            int start = Math.floorMod(cursor.getAndIncrement(), size);
            boolean groupHasHealthy = false;
            for (int i = 0; i < size; i++) {
                UpstreamCandidate candidate = group.get((start + i) % size);
                if (candidate.health().allows()) {
                    result.add(candidate);
                    groupHasHealthy = true;
                } else {
                    degradedTail.add(candidate);
                }
            }
            if (groupHasHealthy) {
                break;
            }
        }
        result.addAll(degradedTail);
        return result;
    }
}