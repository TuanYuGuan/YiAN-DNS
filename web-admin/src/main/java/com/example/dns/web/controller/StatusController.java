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

import com.example.dns.cache.DnsCache;
import com.example.dns.config.DnsConfig;
import com.example.dns.config.DnsConfigManager;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.dto.StatusDto;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.Map;

/**
 * 状态控制器：GET /api/status——DNS 数据面与 Web 管理面端口分离展示。
 */
public final class StatusController {

    private final DnsConfigManager configManager;
    private final AuthService auth;
    private final long startedAtEpochMs;
    private final boolean webEnabled;
    private final String webBindAddress;
    private final int webPort;
    private final DnsCache cache;

    public StatusController(DnsConfigManager configManager, AuthService auth,
                            long startedAtEpochMs, boolean webEnabled,
                            String webBindAddress, int webPort, DnsCache cache) {
        this.configManager = configManager;
        this.auth = auth;
        this.startedAtEpochMs = startedAtEpochMs;
        this.webEnabled = webEnabled;
        this.webBindAddress = webBindAddress;
        this.webPort = webPort;
        this.cache = cache;
    }

    public void register(HttpRouter router) {
        router.get("/api/status", this::status);
    }

    private void status(HttpExchange exchange, Map<String, String> query) throws Exception {
        DnsConfig config = configManager.current();
        AuthService.Session session = auth.validate(HttpRouter.bearerToken(exchange));
        StatusDto dto = new StatusDto(
                "UP",
                (System.currentTimeMillis() - startedAtEpochMs) / 1000,
                config.server().bindAddress(),
                config.server().udpPort(),
                config.server().tcpPort(),
                config.upstreams().size(),
                config.cache().enabled(),
                config.cache().maxEntries(),
                cache == null ? 0 : cache.size(),
                config.logging().queryLogEnabled(),
                // v1.1.0-Beta3：JSONL/MEMORY 通道已移除，查询日志唯一持久化实现为 SQLite；
                // 字段值固定 "SQLITE" 保留给旧前端消费方（StatusDto.queryLogStorageType）
                "SQLITE",
                webEnabled,
                webBindAddress,
                webPort,
                session == null ? "" : session.username());
        HttpRouter.respondJson(exchange, 200, dto);
    }
}