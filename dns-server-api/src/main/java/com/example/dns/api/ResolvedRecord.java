package com.example.dns.api;

public record ResolvedRecord(
        String name,
        RecordType type,
        int ttl,
        String value
) {
}