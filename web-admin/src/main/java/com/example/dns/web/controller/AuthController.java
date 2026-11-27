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
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.LoginRequest;
import com.example.dns.web.dto.LoginResponse;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpExchange;

import java.util.Map;

/**
 * 认证控制器：POST /api/auth/login（匿名）、POST /api/auth/logout、GET /api/auth/me（需 Bearer）。
 * <p>
 * SQLite 持久化改造：登录成功/失败与登出经可选注入的 {@link AuditLogService}
 * 异步写入 audit_logs 表（来源 IP 记入 details），未启用持久化时行为与旧版完全一致。
 */
public final class AuthController {

    private final AuthService auth;
    private final AuditLogService auditLog;

    public AuthController(AuthService auth) {
        this(auth, null);
    }

    /**
     * 带审计注入的构造器。
     *
     * @param auth     认证服务
     * @param auditLog 操作日志刷盘服务，可为 null（未启用 SQLite 持久化）
     */
    public AuthController(AuthService auth, AuditLogService auditLog) {
        this.auth = auth;
        this.auditLog = auditLog;
    }

    public void register(HttpRouter router) {
        router.anonymous("POST", "/api/auth/login", this::login);
        router.post("/api/auth/logout", this::logout);
        router.get("/api/auth/me", this::me);
    }

    private void login(HttpExchange exchange, Map<String, String> query) throws Exception {
        LoginRequest request = JsonSupport.read(exchange.getRequestBody(), LoginRequest.class);
        AuthService.Session session = auth.login(
                request == null ? null : request.username(),
                request == null ? null : request.password());
        if (session == null) {
            record(exchange, request == null ? null : request.username(),
                    "LOGIN_FAILED", "bad credentials");
            HttpRouter.respondJson(exchange, 401,
                    ApiError.of("BAD_CREDENTIALS", "用户名或密码错误"));
            return;
        }
        record(exchange, session.username(), "LOGIN_SUCCESS", "");
        HttpRouter.respondJson(exchange, 200,
                new LoginResponse(session.token(), session.username(), session.expiresAtEpochMs()));
    }

    private void logout(HttpExchange exchange, Map<String, String> query) throws Exception {
        String token = HttpRouter.bearerToken(exchange);
        AuthService.Session session = auth.validate(token);
        boolean removed = auth.logout(token);
        if (session != null && removed) {
            record(exchange, session.username(), "LOGOUT", "");
        }
        HttpRouter.respondJson(exchange, 200, Map.of("loggedOut", removed));
    }

    /** 审计记录入口：未启用持久化时静默跳过；客户端 IP 独立写入 client_ip 列。 */
    private void record(HttpExchange exchange, String username, String action, String note) {
        if (auditLog == null) {
            return;
        }
        String remote = exchange.getRemoteAddress() == null
                ? "" : exchange.getRemoteAddress().getAddress().getHostAddress();
        auditLog.record(username, remote, action, "auth", note == null ? "" : note);
    }

    private void me(HttpExchange exchange, Map<String, String> query) throws Exception {
        AuthService.Session session = auth.validate(HttpRouter.bearerToken(exchange));
        HttpRouter.respondJson(exchange, 200, Map.of(
                "username", session.username(),
                "expiresAtEpochMs", session.expiresAtEpochMs(),
                "activeSessions", auth.activeSessions()));
    }
}