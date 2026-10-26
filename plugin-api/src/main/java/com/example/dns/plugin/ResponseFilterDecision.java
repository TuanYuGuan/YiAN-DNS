package com.example.dns.plugin;

import com.example.dns.api.DnsResponse;

public sealed interface ResponseFilterDecision {

    record Continue(DnsResponse response) implements ResponseFilterDecision {
    }

    record Drop() implements ResponseFilterDecision {
    }
}