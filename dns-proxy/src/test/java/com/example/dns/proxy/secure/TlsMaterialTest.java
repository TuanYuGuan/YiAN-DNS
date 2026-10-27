package com.example.dns.proxy.secure;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TlsMaterialTest {

    @TempDir
    Path tempDir;

    @Test
    void coversHostnameMatchesSanDnsNameCaseInsensitive() throws Exception {
        TlsMaterial material = SecureDnsTestSupport.generateTlsMaterial(tempDir, "san-match");
        assertTrue(material.coversHostname("localhost"));
        assertTrue(material.coversHostname("LOCALHOST"));
        assertFalse(material.coversHostname("dns.example.com"));
        assertFalse(material.coversHostname("example.com"));
        assertFalse(material.coversHostname("localhost.localdomain"));
    }

    @Test
    void coveredDnsNamesListsSanEntriesWithoutIp() throws Exception {
        TlsMaterial material = SecureDnsTestSupport.generateTlsMaterial(tempDir, "san-list");
        assertEquals(List.of("localhost"), material.coveredDnsNames(), "仅列 dNSName，不含 ip SAN");
    }

    @Test
    void coversHostnameSupportsSingleLevelWildcard() throws Exception {
        TlsMaterial material = SecureDnsTestSupport.generateTlsMaterial(tempDir, "wildcard",
                "CN=*.example.com", "SAN=dns:*.example.com");
        assertTrue(material.coversHostname("a.example.com"));
        assertTrue(material.coversHostname("A.Example.COM"));
        assertFalse(material.coversHostname("example.com"), "通配符不覆盖裸域");
        assertFalse(material.coversHostname("a.b.example.com"), "通配符仅匹配一级子域");
        assertEquals(List.of("*.example.com"), material.coveredDnsNames());
    }

    @Test
    void coversHostnameFallsBackToCnWhenNoDnsSan() throws Exception {
        TlsMaterial material = SecureDnsTestSupport.generateTlsMaterial(tempDir, "cn-only",
                "CN=dns.example.com", "SAN=ip:127.0.0.1");
        assertTrue(material.coversHostname("dns.example.com"), "无 dNSName 时回退 CN");
        assertFalse(material.coversHostname("localhost"));
        assertEquals(List.of("dns.example.com"), material.coveredDnsNames());
    }
}