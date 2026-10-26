package com.example.dns.plugin;

public interface DnsPlugin {

    String getName();

    String getVersion();

    String getDescription();

    default void start(PluginContext context) {
    }

    default void stop() {
    }
}