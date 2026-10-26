package com.example.dns.core.util;

import java.util.Locale;

public final class DomainName {

    private DomainName() {
    }

    public static String normalize(String name) {
        if (name == null || name.isEmpty()) {
            return "";
        }
        String n = name.trim().toLowerCase(Locale.ROOT);
        while (n.endsWith(".")) {
            n = n.substring(0, n.length() - 1);
        }
        return n;
    }

    public static boolean isSubdomainOf(String child, String parent) {
        String c = normalize(child);
        String p = normalize(parent);
        if (p.isEmpty()) {
            return false;
        }
        return c.equals(p) || c.endsWith("." + p);
    }
}