package com.example.dns.web.dto;

import com.example.dns.plugin.DnsPlugin;

import java.util.List;

/**
 * GET /api/plugins 响应：ServiceLoader 装载的插件元信息列表。
 */
public record PluginListResponse(int count, List<PluginDto> plugins) {

    public PluginListResponse {
        plugins = plugins == null ? List.of() : List.copyOf(plugins);
    }

    public record PluginDto(String name, String version, String description) {

        public static PluginDto from(DnsPlugin plugin) {
            return new PluginDto(plugin.getName(), plugin.getVersion(), plugin.getDescription());
        }
    }
}