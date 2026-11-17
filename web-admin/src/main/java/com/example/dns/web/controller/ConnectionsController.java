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