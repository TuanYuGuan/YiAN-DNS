package com.example.dns.api;

import java.util.List;
import java.util.Objects;

public record DnsResponse(
        String requestId,
        DnsErrorCode rcode,
        List<ResolvedRecord> answers,
        boolean fromCache,
        String upstreamAddress,
        long elapsedMs
) {
    public DnsResponse {
        Objects.requireNonNull(requestId, "requestId");
        Objects.requireNonNull(rcode, "rcode");
        answers = answers == null ? List.of() : List.copyOf(answers);
    }

    public static DnsResponse blocked(String requestId) {
        return new DnsResponse(requestId, DnsErrorCode.FILTERED, List.of(), false, null, 0);
    }

    public static DnsResponse error(String requestId, DnsErrorCode code) {
        return new DnsResponse(requestId, code, List.of(), false, null, 0);
    }
}