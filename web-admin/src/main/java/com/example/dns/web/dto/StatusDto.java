package com.example.dns.web.dto;

/**
 * 服务状态：DNS 监听与 Web 管理端口分离展示，附上游/缓存/日志摘要。
 */
public record StatusDto(
        String status,
        long uptimeSeconds,
        String dnsBindAddress,
        int dnsUdpPort,
        int dnsTcpPort,
        int upstreamCount,
        boolean cacheEnabled,
        int cacheMaxEntries,
        long cacheSize,
        boolean queryLogEnabled,
        String queryLogStorageType,
        boolean webEnabled,
        String webBindAddress,
        int webPort,
        String adminUsername
) {
}