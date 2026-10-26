package com.example.dns.plugin;

import java.util.Map;

public interface DnsMetricsCollector extends DnsPlugin {

    void increment(String name, long delta);

    void recordLatency(String name, long millis);

    void setGauge(String name, double value);

    Map<String, Double> snapshot();
}