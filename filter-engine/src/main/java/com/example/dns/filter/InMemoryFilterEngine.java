package com.example.dns.filter;

import com.example.dns.core.util.DomainName;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class InMemoryFilterEngine implements FilterEngine {

    private volatile Set<String> blocklist = ConcurrentHashMap.newKeySet();
    private volatile Set<String> allowlist = ConcurrentHashMap.newKeySet();

    @Override
    public FilterDecision evaluate(String normalizedQname) {
        String qname = DomainName.normalize(normalizedQname);
        for (String allowed : allowlist) {
            if (DomainName.isSubdomainOf(qname, allowed)) {
                return FilterDecision.ALLOW;
            }
        }
        for (String blocked : blocklist) {
            if (DomainName.isSubdomainOf(qname, blocked)) {
                return FilterDecision.BLOCK;
            }
        }
        return FilterDecision.DEFAULT;
    }

    @Override
    public void reload() {
    }

    public void setBlocklist(Set<String> entries) {
        Set<String> next = ConcurrentHashMap.newKeySet();
        for (String entry : entries) {
            String normalized = DomainName.normalize(entry);
            if (!normalized.isEmpty()) {
                next.add(normalized);
            }
        }
        this.blocklist = next;
    }

    public void setAllowlist(Set<String> entries) {
        Set<String> next = ConcurrentHashMap.newKeySet();
        for (String entry : entries) {
            String normalized = DomainName.normalize(entry);
            if (!normalized.isEmpty()) {
                next.add(normalized);
            }
        }
        this.allowlist = next;
    }
}