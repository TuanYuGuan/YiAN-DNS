/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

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