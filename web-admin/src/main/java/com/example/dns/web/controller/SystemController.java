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

import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.SystemActionResponse;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.Map;

/**
 * 系统控制 API：
 * <ul>
 *   <li>POST /api/system/restart：异步重启 DNS/Web 服务；</li>
 *   <li>POST /api/system/shutdown：异步关闭服务（main 启动时退出 JVM）。</li>
 * </ul>
 * 指令采用延迟执行，保证 HTTP 202 响应先返回客户端。
 */
public final class SystemController {

    private final Runnable restartHandler;
    private final Runnable shutdownHandler;

    public SystemController(Runnable restartHandler, Runnable shutdownHandler) {
        this.restartHandler = restartHandler;
        this.shutdownHandler = shutdownHandler;
    }

    public void register(HttpRouter router) {
        router.post("/api/system/restart", this::restart);
        router.post("/api/system/shutdown", this::shutdown);
    }

    private void restart(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (restartHandler == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("SYSTEM_CONTROL_DISABLED", "当前运行模式不支持重启"));
            return;
        }
        HttpRouter.respondJson(exchange, 202,
                new SystemActionResponse(true, "服务将在约 300ms 后重启，请稍候重新登录"));
        restartHandler.run();
    }

    private void shutdown(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (shutdownHandler == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("SYSTEM_CONTROL_DISABLED", "当前运行模式不支持关闭"));
            return;
        }
        HttpRouter.respondJson(exchange, 202,
                new SystemActionResponse(true, "服务将在约 300ms 后关闭"));
        shutdownHandler.run();
    }
}