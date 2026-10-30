package com.example.dns.upstream.selector;

import com.example.dns.api.DnsRequest;
import com.example.dns.upstream.UpstreamCandidate;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/**
 * 随机策略：每次查询随机打乱候选顺序；健康候选始终排在熔断候选之前，
 * 保证随机分流不会优先落到已熔断的上游。
 */
public final class RandomSelector implements UpstreamSelector {

    private final List<UpstreamCandidate> candidates;

    public RandomSelector(List<UpstreamCandidate> candidates) {
        if (candidates == null || candidates.isEmpty()) {
            throw new IllegalArgumentException("candidates 不能为空");
        }
        this.candidates = List.copyOf(candidates);
    }

    @Override
    public List<UpstreamCandidate> candidates(DnsRequest request) {
        List<UpstreamCandidate> healthy = new ArrayList<>(candidates.size());
        List<UpstreamCandidate> degraded = new ArrayList<>(candidates.size());
        for (UpstreamCandidate candidate : candidates) {
            (candidate.health().allows() ? healthy : degraded).add(candidate);
        }
        ThreadLocalRandom random = ThreadLocalRandom.current();
        Collections.shuffle(healthy, random);
        Collections.shuffle(degraded, random);
        healthy.addAll(degraded);
        return healthy;
    }
}