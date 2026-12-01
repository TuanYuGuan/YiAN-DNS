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
import com.example.dns.web.auth.LoginRateLimiter;
import com.example.dns.web.auth.SecurityAuditFilter;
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
 * <p>
 * 防暴力破解（等保 2.0，MiMO 红队 P0）：登录入口经 {@link LoginRateLimiter}
 * 按 IP 频控——同一 IP 60 秒内连续失败 5 次后，第 6 次请求直接返回
 * {@code 429 Too Many Requests}（附 {@code Retry-After: 60} 头）并写
 * {@code BRUTE_FORCE_BLOCKED} 审计，绝不再执行密码校验；回环地址豁免、
 * 内网地址阈值放宽，防运维自锁。
 */
public final class AuthController {

    private final AuthService auth;
    private final AuditLogService auditLog;
    /** 安全事件审计过滤器（可为 null）：登录失败经此写入 LOGIN_FAILED 并累计防刷计数。 */
    private final SecurityAuditFilter securityAudit;
    /** 登录频控拦截器：超限 IP 直接 429（回环豁免、内网放宽）。 */
    private final LoginRateLimiter loginLimiter;

    public AuthController(AuthService auth) {
        this(auth, null, null);
    }

    /**
     * 兼容旧构造器：仅注入审计 VIP 通道（无防刷过滤器）。
     *
     * @param auth     认证服务
     * @param auditLog 操作日志刷盘服务，可为 null（未启用 SQLite 持久化）
     */
    public AuthController(AuthService auth, AuditLogService auditLog) {
        this(auth, auditLog, null);
    }

    /**
     * 带审计与防刷注入的构造器：频控使用生产默认参数（5 次/60 秒 + 内网豁免）。
     *
     * @param auth          认证服务
     * @param auditLog      操作日志刷盘服务，可为 null（未启用 SQLite 持久化）
     * @param securityAudit 安全事件审计过滤器；非 null 时登录失败走
     *                      LOGIN_FAILED + BRUTE_FORCE_DETECTED（60 秒超 5 次）链路
     */
    public AuthController(AuthService auth, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit) {
        this(auth, auditLog, securityAudit, new LoginRateLimiter());
    }

    /**
     * 完整构造器（测试/自定义频控参数注入）。
     *
     * @param auth          认证服务
     * @param auditLog      操作日志刷盘服务，可为 null
     * @param securityAudit 安全事件审计过滤器，可为 null
     * @param loginLimiter  登录频控拦截器（非 null；测试可关闭内网豁免以验证 429）
     */
    public AuthController(AuthService auth, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit, LoginRateLimiter loginLimiter) {
        this.auth = auth;
        this.auditLog = auditLog;
        this.securityAudit = securityAudit;
        this.loginLimiter = loginLimiter;
    }

    public void register(HttpRouter router) {
        router.anonymous("POST", "/api/auth/login", this::login);
        router.post("/api/auth/logout", this::logout);
        router.get("/api/auth/me", this::me);
    }

    private void login(HttpExchange exchange, Map<String, String> query) throws Exception {
        String clientIp = SecurityAuditFilter.clientIpOf(exchange);
        // 防暴力破解第一道闸：同 IP 窗口内失败超限直接 429，绝不执行密码校验
        if (!loginLimiter.tryAcquire(clientIp)) {
            if (securityAudit != null) {
                securityAudit.onBruteForceBlocked(clientIp,
                        requestUsername(exchange, query),
                        "登录失败次数超过频控阈值，请求已被拒绝（Retry-After "
                                + LoginRateLimiter.RETRY_AFTER_SECONDS + " 秒）");
            }
            exchange.getResponseHeaders().add("Retry-After",
                    String.valueOf(LoginRateLimiter.RETRY_AFTER_SECONDS));
            HttpRouter.respondJson(exchange, 429,
                    ApiError.of("TOO_MANY_ATTEMPTS", "登录尝试过于频繁，请稍后再试"));
            return;
        }
        LoginRequest request = JsonSupport.read(exchange.getRequestBody(), LoginRequest.class);
        AuthService.Session session = auth.login(
                request == null ? null : request.username(),
                request == null ? null : request.password());
        if (session == null) {
            loginLimiter.recordFailure(clientIp);
            if (securityAudit != null) {
                // 等保审计：密码错误（401）写入 LOGIN_FAILED 并累计同 IP 失败次数，
                // 超过阈值（60 秒 5 次）自动追加 BRUTE_FORCE_DETECTED 告警
                securityAudit.onLoginFailed(exchange,
                        request == null ? null : request.username(),
                        "密码错误（BAD_CREDENTIALS）");
            } else {
                record(exchange, request == null ? null : request.username(),
                        "LOGIN_FAILED", "bad credentials");
            }
            HttpRouter.respondJson(exchange, 401,
                    ApiError.of("BAD_CREDENTIALS", "用户名或密码错误"));
            return;
        }
        loginLimiter.recordSuccess(clientIp);
        record(exchange, session.username(), "LOGIN_SUCCESS", "");
        HttpRouter.respondJson(exchange, 200,
                new LoginResponse(session.token(), session.username(), session.expiresAtEpochMs()));
    }

    /**
     * 429 审计留痕用的用户名提取：请求体是 JSON 登录请求时取尝试的用户名；
     * 解析失败（攻击者常发垃圾 body）返回空串（落库归一化 anonymous），绝不抛异常。
     */
    private static String requestUsername(HttpExchange exchange, Map<String, String> query) {
        try {
            LoginRequest request = JsonSupport.read(exchange.getRequestBody(), LoginRequest.class);
            return request == null || request.username() == null
                    ? "" : request.username();
        } catch (Exception ignored) {
            return "";
        }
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