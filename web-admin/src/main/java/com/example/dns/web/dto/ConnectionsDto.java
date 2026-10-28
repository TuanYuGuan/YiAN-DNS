package com.example.dns.web.dto;

import java.util.Map;

/**
 * GET /api/connections 响应：各传输协议活跃连接数快照。
 */
public record ConnectionsDto(
        Map<String, Long> active,
        long totalActive
) {
    public ConnectionsDto {
        active = active == null ? Map.of() : Map.copyOf(active);
    }
}