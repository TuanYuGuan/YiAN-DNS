package com.example.dns.plugin;

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;

import java.time.Duration;
import java.util.Optional;

public interface DnsCacheProvider extends DnsPlugin {

    Optional<DnsResponse> get(DnsRequest request);

    void put(DnsRequest request, DnsResponse response, Duration ttl);

    void invalidate(DnsRequest request);

    void clear();
}