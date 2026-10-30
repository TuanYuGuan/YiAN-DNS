package com.example.dns.upstream.selector;

import com.example.dns.api.DnsRequest;
import com.example.dns.upstream.UpstreamCandidate;

import java.util.List;

/**
 * 顺序策略：严格按配置顺序返回候选，不做轮询起点偏移。
 * 熔断中的候选由 {@code UpstreamForwarder} 在尝试阶段跳过，耗尽后继续尝试后续候选。
 */
public final class SequentialSelector implements UpstreamSelector {

    private final List<UpstreamCandidate> candidates;

    public SequentialSelector(List<UpstreamCandidate> candidates) {
        if (candidates == null || candidates.isEmpty()) {
            throw new IllegalArgumentException("candidates 不能为空");
        }
        this.candidates = List.copyOf(candidates);
    }

    @Override
    public List<UpstreamCandidate> candidates(DnsRequest request) {
        return candidates;
    }
}