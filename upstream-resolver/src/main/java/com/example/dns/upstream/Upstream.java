package com.example.dns.upstream;

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;

import java.util.concurrent.CompletionStage;

public interface Upstream {

    String address();

    UpstreamProtocol protocol();

    boolean isHealthy();

    CompletionStage<DnsResponse> resolve(DnsRequest request);
}