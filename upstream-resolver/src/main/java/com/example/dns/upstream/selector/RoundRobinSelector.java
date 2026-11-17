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
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 轮询策略：在健康候选间按游标轮询；熔断中的候选排在末尾，
 * 保证健康候选耗尽后仍可作为兜底尝试。
 *
 * <p>游标只在健康子集上轮转：有 k 个健康候选时，每个候选成为首选的概率严格为 1/k；
 * 全部健康时与原有实现（按全量候选数取模）逐次等价。</p>
 */
public final class RoundRobinSelector implements UpstreamSelector {

    private final List<UpstreamCandidate> candidates;
    private final AtomicInteger cursor = new AtomicInteger();

    public RoundRobinSelector(List<UpstreamCandidate> candidates) {
        if (candidates == null || candidates.isEmpty()) {
            throw new IllegalArgumentException("candidates 不能为空");
        }
        this.candidates = List.copyOf(candidates);
    }

    @Override
    public List<UpstreamCandidate> candidates(DnsRequest request) {
        int size = candidates.size();
        List<UpstreamCandidate> healthy = new ArrayList<>(size);
        List<UpstreamCandidate> degraded = new ArrayList<>(size);
        for (UpstreamCandidate candidate : candidates) {
            (candidate.health().allows() ? healthy : degraded).add(candidate);
        }
        // 游标只在健康子集上轮转：健康候选数为 k 时，首选分布严格为 1/k。
        // 全健康时 healthy.size() == size，与原实现（按全量候选数取模）逐次等价。
        if (!healthy.isEmpty()) {
            int start = Math.floorMod(cursor.getAndIncrement(), healthy.size());
            if (start != 0) {
                List<UpstreamCandidate> rotated = new ArrayList<>(healthy.size());
                for (int i = 0; i < healthy.size(); i++) {
                    rotated.add(healthy.get((start + i) % healthy.size()));
                }
                healthy = rotated;
            }
        }
        healthy.addAll(degraded);
        return healthy;
    }
}