package com.example.dns.logging;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

import static org.junit.jupiter.api.Assertions.assertTrue;

class QueryLogEntryTest {

    @Test
    void legacyConstructorDefaultsMatchedRuleToEmpty() {
        QueryLogEntry entry = new QueryLogEntry(1000L, "192.168.1.2", "example.com", "A",
                "NOERROR", false, false, "223.5.5.5", 12);
        assertEquals("", entry.matchedRule());
        assertEquals("example.com", entry.qname());
        assertEquals(12L, entry.elapsedMs());
    }

    @Test
    void nullFieldsAreNormalized() {
        QueryLogEntry entry = new QueryLogEntry(1L, "10.0.0.1", "a.b", "AAAA",
                "NXDOMAIN", true, true, null, -5, null);
        assertEquals("", entry.upstream());
        assertEquals("", entry.matchedRule());
        assertEquals(0L, entry.elapsedMs());
        assertTrue(entry.blocked());
        assertTrue(entry.fromCache());
    }

    @Test
    void recordEqualityHolds() {
        QueryLogEntry a = new QueryLogEntry(1L, "c", "q", "A", "NOERROR", false, false, "", 0, "rule1");
        QueryLogEntry b = new QueryLogEntry(1L, "c", "q", "A", "NOERROR", false, false, "", 0, "rule1");
        assertEquals(a, b);
        assertTrue(new QueryLogEntry(1L, "c", "q", "A", "NOERROR", true, false, "", 0, "").blocked());
    }
}