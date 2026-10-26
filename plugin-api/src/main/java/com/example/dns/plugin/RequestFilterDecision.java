package com.example.dns.plugin;

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;

public sealed interface RequestFilterDecision {

    record Continue(DnsRequest request) implements RequestFilterDecision {
    }

    record Respond(DnsResponse response) implements RequestFilterDecision {
    }

    record Drop() implements RequestFilterDecision {
    }
}