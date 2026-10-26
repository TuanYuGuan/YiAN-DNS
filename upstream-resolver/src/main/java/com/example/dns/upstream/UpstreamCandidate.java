package com.example.dns.upstream;

import com.example.dns.upstream.health.UpstreamHealth;
import com.example.dns.upstream.transport.UpstreamTransport;

import java.util.Objects;

/**
 * 可调度的上游候选：配置 + 传输通道 + 健康状态。
 */
public record UpstreamCandidate(
        UpstreamEndpoint endpoint,
        UpstreamTransport transport,
        UpstreamHealth health
) {

    public UpstreamCandidate {
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(transport, "transport");
        Objects.requireNonNull(health, "health");
    }

    public String authority() {
        return transport.authority();
    }
}