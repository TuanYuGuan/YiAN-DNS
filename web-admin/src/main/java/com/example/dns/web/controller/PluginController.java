/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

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