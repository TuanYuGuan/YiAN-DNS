package com.example.dns.upstream.balancer;

import com.example.dns.upstream.Upstream;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public final class RoundRobinLoadBalancer implements LoadBalancer {

    private final List<Upstream> upstreams;
    private final AtomicInteger cursor = new AtomicInteger();

    public RoundRobinLoadBalancer(List<Upstream> upstreams) {
        this.upstreams = List.copyOf(upstreams);
        if (this.upstreams.isEmpty()) {
            throw new IllegalArgumentException("upstreams 不能为空");
        }
    }

    @Override
    public Upstream select() {
        int size = upstreams.size();
        int index = Math.floorMod(cursor.getAndIncrement(), size);
        for (int i = 0; i < size; i++) {
            Upstream candidate = upstreams.get((index + i) % size);
            if (candidate.isHealthy()) {
                return candidate;
            }
        }
        return upstreams.get(index);
    }
}