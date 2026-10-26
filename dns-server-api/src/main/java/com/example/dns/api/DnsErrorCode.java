package com.example.dns.api;

public enum DnsErrorCode {
    NOERROR(0),
    FORMERR(1),
    SERVFAIL(2),
    NXDOMAIN(3),
    NOTIMP(4),
    REFUSED(5),
    UPSTREAM_TIMEOUT(1001),
    UPSTREAM_FAILURE(1002),
    FILTERED(1003),
    CACHE_ERROR(1004),
    INTERNAL_ERROR(1005);

    private final int code;

    DnsErrorCode(int code) {
        this.code = code;
    }

    public int code() {
        return code;
    }
}