package com.example.dns.api;

import java.net.InetSocketAddress;
import java.util.Objects;

public record DnsRequest(
        String id,
        String clientAddress,
        String qname,
        RecordType qtype,
        boolean recursionDesired,
        long receivedAtEpochMs,
        byte[] rawQuery
) {
    public DnsRequest {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(clientAddress, "clientAddress");
        Objects.requireNonNull(qname, "qname");
        Objects.requireNonNull(qtype, "qtype");
    }

    public String normalizedQname() {
        String n = qname.toLowerCase();
        return n.endsWith(".") ? n.substring(0, n.length() - 1) : n;
    }
}