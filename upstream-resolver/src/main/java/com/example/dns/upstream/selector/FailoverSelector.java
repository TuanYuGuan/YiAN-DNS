package com.example.dns.upstream.selector;

import com.example.dns.api.DnsRequest;
import com.example.dns.upstream.UpstreamCandidate;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * 故障切换策略：固定顺序尝试（priority 升序 + 配置顺序），
 * 不做主动分流；健康候选在前、熔断候选垫底兜底。
 */
public final class FailoverSelector implements UpstreamSelector {

    private final List<UpstreamCandidate> ordered;

    public FailoverSelector(List<UpstreamCandidate> candidates) {
        if (candidates == null || candidates.isEmpty()) {
            throw new IllegalArgumentException("candidates 不能为空");
        }
        this.ordered = candidates.stream()
                .sorted(Comparator.comparingInt(c -> c.endpoint().priority()))
                .toList();
    }

    @Override
    public List<UpstreamCandidate> candidates(DnsRequest request) {
        List<UpstreamCandidate> healthy = new ArrayList<>(ordered.size());
        List<UpstreamCandidate> degraded = new ArrayList<>(ordered.size());
        for (UpstreamCandidate candidate : ordered) {
            (candidate.health().allows() ? healthy : degraded).add(candidate);
        }
        healthy.addAll(degraded);
        return healthy;
    }
}