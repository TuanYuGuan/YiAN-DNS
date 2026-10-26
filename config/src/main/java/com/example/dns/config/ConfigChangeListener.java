package com.example.dns.config;

/**
 * 配置变更监听：section 为顶层段名（server/upstreams/filter/cache/logging/web/plugins），
 * "*" 表示关注全部段。
 */
@FunctionalInterface
public interface ConfigChangeListener {

    void onChange(String section, DnsConfig config);
}