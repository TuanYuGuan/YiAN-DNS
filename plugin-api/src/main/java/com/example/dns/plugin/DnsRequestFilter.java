package com.example.dns.plugin;

import com.example.dns.api.DnsRequest;

public interface DnsRequestFilter extends DnsPlugin {

    RequestFilterDecision filter(DnsRequest request);
}