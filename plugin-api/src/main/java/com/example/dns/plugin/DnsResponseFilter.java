package com.example.dns.plugin;

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;

public interface DnsResponseFilter extends DnsPlugin {

    ResponseFilterDecision filter(DnsRequest request, DnsResponse response);
}