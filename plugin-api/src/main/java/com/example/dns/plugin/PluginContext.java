package com.example.dns.plugin;

import java.util.Map;

public interface PluginContext {

    Map<String, String> pluginConfig();

    void log(String message);
}