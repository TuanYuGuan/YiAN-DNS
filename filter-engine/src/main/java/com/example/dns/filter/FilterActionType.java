package com.example.dns.filter;

public enum FilterActionType {
    PASS,
    BLOCK_NXDOMAIN,
    REWRITE_A,
    REWRITE_AAAA,
    CUSTOM_CNAME
}