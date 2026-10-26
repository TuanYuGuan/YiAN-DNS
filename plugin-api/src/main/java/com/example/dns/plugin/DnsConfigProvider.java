package com.example.dns.plugin;

import java.util.Map;

public interface DnsConfigProvider extends DnsPlugin {

    String getString(String key);

    String getString(String key, String defaultValue);

    int getInt(String key, int defaultValue);

    long getLong(String key, long defaultValue);

    boolean getBoolean(String key, boolean defaultValue);

    Map<String, String> subset(String prefix);
}