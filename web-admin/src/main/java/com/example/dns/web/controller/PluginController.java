package com.example.dns.web.controller;

import com.example.dns.plugin.DnsPlugin;
import com.example.dns.web.dto.PluginListResponse;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.List;
import java.util.Map;

/**
 * 插件控制器：GET /api/plugins——列出启动期 ServiceLoader 装载的插件元信息。
 */
public final class PluginController {

    private final List<DnsPlugin> plugins;

    public PluginController(List<DnsPlugin> plugins) {
        this.plugins = plugins == null ? List.of() : List.copyOf(plugins);
    }

    public void register(HttpRouter router) {
        router.get("/api/plugins", this::list);
    }

    private void list(HttpExchange exchange, Map<String, String> query) throws Exception {
        List<PluginListResponse.PluginDto> dtos = plugins.stream()
                .map(PluginListResponse.PluginDto::from)
                .toList();
        HttpRouter.respondJson(exchange, 200, new PluginListResponse(dtos.size(), dtos));
    }
}