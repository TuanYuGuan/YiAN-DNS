package com.example.dns.web.controller;

import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.web.dto.ConnectionsDto;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.Map;

/**
 * 连接状态控制器：GET /api/connections——各传输协议（TCP/DoT/DoH/YIANLINK）活跃连接数。
 * tracker 为 null（未启用追踪）时返回空快照。
 */
public final class ConnectionsController {

    private final ConnectionsTracker tracker;

    public ConnectionsController(ConnectionsTracker tracker) {
        this.tracker = tracker;
    }

    public void register(HttpRouter router) {
        router.get("/api/connections", this::connections);
    }

    private void connections(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (tracker == null) {
            HttpRouter.respondJson(exchange, 200, new ConnectionsDto(Map.of(), 0L, 0L));
            return;
        }
        HttpRouter.respondJson(exchange, 200, new ConnectionsDto(
                tracker.snapshot(), tracker.totalActive(), tracker.activeCount("YIANLINK")));
    }
}