package com.example.dns.web.controller;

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

    public StatusController(DnsConfigManager configManager, AuthService auth,
                            long startedAtEpochMs, boolean webEnabled,
                            String webBindAddress, int webPort) {
        this.configManager = configManager;
        this.auth = auth;
        this.startedAtEpochMs = startedAtEpochMs;
        this.webEnabled = webEnabled;
        this.webBindAddress = webBindAddress;
        this.webPort = webPort;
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
                config.logging().queryLogEnabled(),
                config.logging().storageType(),
                webEnabled,
                webBindAddress,
                webPort,
                session == null ? "" : session.username());
        HttpRouter.respondJson(exchange, 200, dto);
    }
}