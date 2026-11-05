package com.example.dns.web.dto;

import java.util.Map;

/**
 * GET /api/connections 响应：各传输协议活跃连接数快照。
 * yianLinkConnections 为 YiANLink 私有传输的独立计数字段；
 * totalActive 已合并全部协议（含 YIANLINK）。
 */
public record ConnectionsDto(
        Map<String, Long> active,
        long totalActive,
        long yianLinkConnections
) {
    public ConnectionsDto {
        active = active == null ? Map.of() : Map.copyOf(active);
    }
}