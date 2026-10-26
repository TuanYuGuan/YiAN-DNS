package com.example.dns.upstream.selector;

import com.example.dns.api.DnsRequest;
import com.example.dns.upstream.UpstreamCandidate;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 轮询策略：在健康候选间按游标轮询；熔断中的候选排在末尾，
 * 保证健康候选耗尽后仍可作为兜底尝试。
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
        int start = Math.floorMod(cursor.getAndIncrement(), size);
        List<UpstreamCandidate> healthy = new ArrayList<>(size);
        List<UpstreamCandidate> degraded = new ArrayList<>(size);
        for (int i = 0; i < size; i++) {
            UpstreamCandidate candidate = candidates.get((start + i) % size);
            (candidate.health().allows() ? healthy : degraded).add(candidate);
        }
        healthy.addAll(degraded);
        return healthy;
    }
}