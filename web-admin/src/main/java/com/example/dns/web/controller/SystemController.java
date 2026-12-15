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

import com.example.dns.storage.AuditLogService;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.auth.Resource;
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
 * 重启/关机指令经可选的 {@link AuditLogService} 记入操作日志。
 */
public final class SystemController {

    private final Runnable restartHandler;
    private final Runnable shutdownHandler;
    private final AuthService auth;
    private final AuditLogService auditLog;

    public SystemController(Runnable restartHandler, Runnable shutdownHandler) {
        this(restartHandler, shutdownHandler, null, null);
    }

    /**
     * 带审计注入的构造器。
     *
     * @param restartHandler  重启动作
     * @param shutdownHandler 关机动作
     * @param auth            认证服务（解析操作用户），可为 null
     * @param auditLog        操作日志服务，可为 null
     */
    public SystemController(Runnable restartHandler, Runnable shutdownHandler,
                            AuthService auth, AuditLogService auditLog) {
        this.restartHandler = restartHandler;
        this.shutdownHandler = shutdownHandler;
        this.auth = auth;
        this.auditLog = auditLog;
    }

    public void register(HttpRouter router) {
        // 系统操作（重启/关闭）：独立高危权限位 EXECUTE，默认仅 SUPER_ADMIN（可单独授予）
        router.systemOp("POST", "/api/system/restart", this::restart);
        router.systemOp("POST", "/api/system/shutdown", this::shutdown);
    }

    private void restart(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (restartHandler == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("SYSTEM_CONTROL_DISABLED", "当前运行模式不支持重启"));
            return;
        }
        record(exchange, "SYSTEM_RESTART");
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
        record(exchange, "SYSTEM_SHUTDOWN");
        HttpRouter.respondJson(exchange, 202,
                new SystemActionResponse(true, "服务将在约 300ms 后关闭"));
        shutdownHandler.run();
    }

    /** 记一条操作日志（服务未注入时静默）。 */
    private void record(HttpExchange exchange, String action) {
        if (auditLog == null) {
            return;
        }
        String username = "anonymous";
        if (auth != null) {
            AuthService.Session session = auth.validate(HttpRouter.bearerToken(exchange));
            if (session != null) {
                username = session.username();
            }
        }
        auditLog.record(username, remoteIp(exchange), action, "system", "");
    }

    /** 管理面客户端 IP。 */
    private static String remoteIp(HttpExchange exchange) {
        return exchange.getRemoteAddress() == null
                ? "" : exchange.getRemoteAddress().getAddress().getHostAddress();
    }
}