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
import com.example.dns.web.auth.Role;
import com.example.dns.web.auth.SecurityAuditFilter;
import com.example.dns.web.auth.PermissionService;
import com.example.dns.web.auth.UserService;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.ChangePasswordRequest;
import com.example.dns.web.dto.LoginRequest;
import com.example.dns.web.dto.LoginResponse;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpExchange;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.BooleanSupplier;

/**
 * 认证控制器：POST /api/auth/login（匿名）、POST /api/auth/logout、GET /api/auth/me、
 * POST /api/auth/change-password（修改自己密码）。
 * <p>
 * 多用户体系：登录成功响应携带角色与强制改密标志；{@code /me} 同步返回角色，
 * 供前端据角色隐藏「用户与权限」页签。防暴力破解：IP 维度 + 用户名维度双重频控。
 */
public final class AuthController {

    private final AuthService auth;
    private final AuditLogService auditLog;
    private final SecurityAuditFilter securityAudit;
    /** IP 维度登录频控（历史 60s 策略；防单 IP 爆破）。 */
    private final LoginRateLimiter legacyIpLimiter;
    /** 用户名维度登录频控（历史 60s 策略；防分布式对单账号爆破）。 */
    private final LoginRateLimiter legacyUserLimiter;
    /** 等保二级频控：300s 窗口 + (username, ip) 账号维度（开启合规时使用）。 */
    private final LoginRateLimiter complianceLimiter;
    /** 等保二级开关供应器（每次登录读取当前配置快照，切换无需重启）。 */
    private final BooleanSupplier level2Supplier;
    /** 多用户改密服务（可为 null：旧单账号模式不支持自助改密）。 */
    private final UserService userService;
    /** 细粒度权限服务（可为 null：me 不返回 permissions）。 */
    private final PermissionService permissionService;

    public AuthController(AuthService auth) {
        this(auth, null, null);
    }

    public AuthController(AuthService auth, AuditLogService auditLog) {
        this(auth, auditLog, null);
    }

    public AuthController(AuthService auth, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit) {
        this(auth, auditLog, securityAudit, new LoginRateLimiter());
    }

    public AuthController(AuthService auth, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit, LoginRateLimiter loginLimiter) {
        this(auth, auditLog, securityAudit, loginLimiter, null, null);
    }

    /** 注入多用户改密服务的便捷构造器（生产装配使用）。 */
    public AuthController(AuthService auth, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit, UserService userService) {
        this(auth, auditLog, securityAudit, new LoginRateLimiter(), userService, null);
    }

    /** 注入多用户改密 + 细粒度权限服务（生产装配使用，me 返回 permissions）。 */
    public AuthController(AuthService auth, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit, UserService userService,
                          PermissionService permissionService) {
        this(auth, auditLog, securityAudit, new LoginRateLimiter(), userService,
                permissionService);
    }

    /**
     * 完整构造器。
     *
     * @param auth          认证服务
     * @param auditLog      操作日志服务，可为 null
     * @param securityAudit 安全事件审计过滤器，可为 null
     * @param loginLimiter  IP 维度频控（非 null；测试可调参）
     * @param userService   多用户改密服务；null 时 /change-password 返回 503
     */
    public AuthController(AuthService auth, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit, LoginRateLimiter loginLimiter,
                          UserService userService, PermissionService permissionService) {
        this(auth, auditLog, securityAudit, loginLimiter, new LoginRateLimiter(),
                new LoginRateLimiter(LoginRateLimiter.DEFAULT_MAX_FAILURES,
                        LoginRateLimiter.COMPLIANCE_WINDOW_MS, true, true),
                userService, permissionService, () -> false);
    }

    /**
     * 完整构造器（等保二级开关装配）。
     *
     * @param auth                认证服务
     * @param auditLog            操作日志服务，可为 null
     * @param securityAudit       安全事件审计过滤器，可为 null
     * @param legacyIpLimiter     历史 IP 维度频控（60s）
     * @param legacyUserLimiter   历史用户名维度频控（60s）
     * @param complianceLimiter   等保二级频控（300s + 账号维度）
     * @param userService         多用户改密服务；null 时 /change-password 返回 503
     * @param permissionService   细粒度权限服务，可为 null
     * @param level2Supplier      合规开关供应器（null 视为关闭）
     */
    public AuthController(AuthService auth, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit, LoginRateLimiter legacyIpLimiter,
                          LoginRateLimiter legacyUserLimiter, LoginRateLimiter complianceLimiter,
                          UserService userService, PermissionService permissionService,
                          BooleanSupplier level2Supplier) {
        this.auth = auth;
        this.auditLog = auditLog;
        this.securityAudit = securityAudit;
        this.legacyIpLimiter = legacyIpLimiter;
        this.legacyUserLimiter = legacyUserLimiter;
        this.complianceLimiter = complianceLimiter;
        this.userService = userService;
        this.permissionService = permissionService;
        this.level2Supplier = level2Supplier == null ? () -> false : level2Supplier;
    }

    public void register(HttpRouter router) {
        router.anonymous("POST", "/api/auth/login", this::login);
        router.add("POST", "/api/auth/logout", true, Role.VIEWER, this::logout);
        router.add("GET", "/api/auth/me", true, Role.VIEWER, this::me);
        // 改密接口：需求主路径 /api/v1/admin/users/change-password，保留旧路径兼容
        router.add("POST", "/api/v1/admin/users/change-password", true, Role.VIEWER,
                this::changePassword);
        router.add("POST", "/api/auth/change-password", true, Role.VIEWER, this::changePassword);
    }

    private void login(HttpExchange exchange, Map<String, String> query) throws Exception {
        String clientIp = resolveClientIp(exchange);
        boolean level2 = level2Supplier.getAsBoolean();
        // 历史策略：同 IP 窗口内失败超限直接 429，绝不再执行密码校验（读 body 之前拦截）
        if (!level2 && !legacyIpLimiter.tryAcquire(clientIp)) {
            blockWith429(exchange, securityAudit, clientIp, requestUsername(exchange),
                    legacyIpLimiter, "登录失败次数超过 IP 频控阈值");
            return;
        }
        LoginRequest request = JsonSupport.read(exchange.getRequestBody(), LoginRequest.class);
        String username = request == null ? null : request.username();
        String userKey = usernameKey(username);
        // 历史策略第二道闸：用户名维度（防分布式对单账号爆破），内网/回环来源豁免
        boolean legacyUserDimension = !level2 && !LoginRateLimiter.isTrustedSource(clientIp);
        if (level2) {
            // 等保策略：300s 窗口 + (username, ip) 账号维度（账号维度对内网不豁免）
            if (!complianceLimiter.tryAcquire(username, clientIp)) {
                blockWith429(exchange, securityAudit, clientIp, username,
                        complianceLimiter, "登录失败次数超过账号/IP 频控阈值");
                return;
            }
        } else if (legacyUserDimension && !legacyUserLimiter.tryAcquire(userKey)) {
            blockWith429(exchange, securityAudit, clientIp, username,
                    legacyUserLimiter, "登录失败次数超过账号频控阈值");
            return;
        }
        AuthService.Session session = auth.login(username,
                request == null ? null : request.password());
        if (session == null) {
            if (level2) {
                complianceLimiter.recordFailure(username, clientIp);
            } else {
                legacyIpLimiter.recordFailure(clientIp);
                if (legacyUserDimension) {
                    legacyUserLimiter.recordFailure(userKey);
                }
            }
            if (securityAudit != null) {
                securityAudit.onLoginFailed(exchange, username, "密码错误（BAD_CREDENTIALS）");
            } else {
                record(exchange, username, "LOGIN_FAILED", "bad credentials");
            }
            HttpRouter.respondJson(exchange, 401,
                    ApiError.of("BAD_CREDENTIALS", "用户名或密码错误"));
            return;
        }
        if (level2) {
            complianceLimiter.recordSuccess(username, clientIp);
        } else {
            legacyIpLimiter.recordSuccess(clientIp);
            if (legacyUserDimension) {
                legacyUserLimiter.recordSuccess(userKey);
            }
        }
        record(exchange, session.username(), "LOGIN_SUCCESS", "");
        HttpRouter.respondJson(exchange, 200,
                new LoginResponse(session.token(), session.username(), session.expiresAtEpochMs(),
                        session.role(), session.passwordChangeRequired()));
    }

    /**
     * H5：解析真实客户端 IP——经 {@link SecurityAuditFilter#clientIp}（合规开启且远端为
     * 可信代理时逐跳剥离 XFF，否则/未注入过滤器时=远端地址），审计与双频控（IP 维度 +
     * (username, ip) 账号维度）统一使用解析结果。合规关闭时不解析 XFF（历史行为）。
     */
    private String resolveClientIp(HttpExchange exchange) {
        return securityAudit != null
                ? securityAudit.clientIp(exchange)
                : SecurityAuditFilter.clientIpOf(exchange);
    }

    /** 429 统一响应：审计留痕 + 动态 Retry-After 头（60 / 300）+ 统一错误体（不泄露锁定维度）。 */
    private void blockWith429(HttpExchange exchange, SecurityAuditFilter audit, String clientIp,
                              String username, LoginRateLimiter limiter, String reason)
            throws Exception {
        long retryAfter = limiter.retryAfterSeconds();
        if (audit != null) {
            audit.onBruteForceBlocked(clientIp, username, reason + "（Retry-After "
                    + retryAfter + " 秒）");
        }
        exchange.getResponseHeaders().add("Retry-After", String.valueOf(retryAfter));
        HttpRouter.respondJson(exchange, 429,
                ApiError.of("TOO_MANY_ATTEMPTS", "登录尝试过于频繁，请稍后再试"));
    }

    /** 用户名维度频控键前缀：避免与 IP 键冲突。 */
    private static String usernameKey(String username) {
        return "u:" + (username == null ? "" : username.trim().toLowerCase());
    }

    private static String requestUsername(HttpExchange exchange) {
        try {
            LoginRequest request = JsonSupport.read(exchange.getRequestBody(), LoginRequest.class);
            return request == null || request.username() == null ? "" : request.username();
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

    private void changePassword(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (userService == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("PASSWORD_CHANGE_UNAVAILABLE", "当前运行模式不支持自助改密"));
            return;
        }
        ChangePasswordRequest request;
        try {
            request = JsonSupport.read(exchange.getRequestBody(), ChangePasswordRequest.class);
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON"));
            return;
        }
        String username = HttpRouter.operatorOf(exchange);
        if (request == null || request.oldPassword() == null || request.newPassword() == null) {
            HttpRouter.respondJson(exchange, 400,
                    ApiError.of("BAD_REQUEST", "oldPassword/newPassword 不能为空"));
            return;
        }
        // H7（仅合规开启）：改密失败接入 (username, ip) 频控——与登录共享同一
        // complianceLimiter（统一认证失败预算，防「登录限死后转改密继续猜」绕过）；
        // 仅 429 桶级冷却，不锁账号、不吊销会话。合规关闭时整段不进入（历史行为）。
        boolean level2 = level2Supplier.getAsBoolean();
        String clientIp = resolveClientIp(exchange);
        if (level2 && !complianceLimiter.tryAcquire(username, clientIp)) {
            blockWith429(exchange, securityAudit, clientIp, username, complianceLimiter,
                    "改密失败次数超过账号/IP 频控阈值（password-change）");
            return;
        }
        try {
            // 后端纵深校验：复杂度（≥12 且含大小写/数字/符号）、新旧不同、确认一致
            UserService.validateChangePassword(request.oldPassword(), request.newPassword(),
                    request.confirmNewPassword());
            userService.changeOwnPassword(username, username,
                    request.oldPassword(), request.newPassword());
            if (level2) {
                // 改密成功清除该 (username, ip) 的认证失败预算（合法用户偶错不被拖累）
                complianceLimiter.recordSuccess(username, clientIp);
            }
        String currentToken = HttpRouter.bearerToken(exchange);
        auth.clearPasswordChangeRequired(currentToken);
        Map<String, Object> body = new java.util.LinkedHashMap<>();
        body.put("changed", true);
        if (request.invalidateOthers()) {
            // 可选：失效该用户其他会话与全部 API Token（当前会话保持）。
            // W2 修复（12-21）：此刻口令已经 config.yaml/sys_users 权威落库生效——
            // 辅助失效段（吊销 Token/查询 userId 的 DB 写）失败不得把改密整体翻转为
            // 失败（原行为：异常裸奔至 HttpRouter 通用 catch → 500 → 前端误报「修改失败」，
            // 而新密码实际可用）。辅助失败降级为非敏感布尔字段；异常堆栈仅本地 stderr
            // （脱敏红线，与 505 兜底同口径）；留审计事件供运维核对未即时吊销的窗口。
            int sessions = 0;
            int tokens = 0;
            boolean auxIncomplete = false;
            try {
                sessions = auth.invalidateOtherSessions(username, currentToken);
                long userId = userService.userIdOf(username);
                tokens = userId < 0 ? 0 : userService.revokeAllTokens(username, userId);
            } catch (Exception e) {
                auxIncomplete = true;
                System.err.println("[ERROR] 改密辅助段（会话/Token 失效）异常，"
                        + "改密本身已成功但存在未即时吊销窗口: " + e);
                e.printStackTrace(System.err);
                record(exchange, username, "PASSWORD_CHANGE_AUX_FAILED",
                        "stage=session-token-invalidation");
            }
            body.put("invalidatedSessions", sessions);
            body.put("revokedTokens", tokens);
            if (auxIncomplete) {
                body.put("sessionInvalidationIncomplete", true);
            }
        }
        HttpRouter.respondJson(exchange, 200, body);
        } catch (IllegalArgumentException e) {
            // H7（仅合规开启）：旧密码错误/口令策略拒绝 → 计入频控 + PASSWORD_CHANGE_FAILED
            // 审计（经 SecurityAuditFilter → AuditLogService 哈希链，不绕过既有审计链）
            if (level2) {
                complianceLimiter.recordFailure(username, clientIp);
                if (securityAudit != null) {
                    securityAudit.onPasswordChangeFailed(exchange, username, e.getMessage());
                }
            }
            HttpRouter.respondJson(exchange, 400,
                    ApiError.of("INVALID_PASSWORD", e.getMessage()));
        }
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
        if (session == null) {
            HttpRouter.respondJson(exchange, 401, ApiError.of("UNAUTHORIZED", "未登录或 token 已过期"));
            return;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("username", session.username());
        body.put("role", session.role());
        body.put("expiresAtEpochMs", session.expiresAtEpochMs());
        body.put("mustChangePassword", session.passwordChangeRequired());
        body.put("activeSessions", auth.activeSessions());
        if (permissionService != null) {
            // 当前用户在各资源面的有效权限（前端按钮隐藏/置灰用）
            body.put("permissions", permissionService.effectiveAll(
                    session.username(), Role.parse(session.role())));
        }
        if (session.tokenName() != null) {
            body.put("tokenName", session.tokenName());
        }
        // 强制改密弹窗出现审计（me 返回待改密=true 即触发前端不可关闭弹窗）
        if (session.passwordChangeRequired()) {
            record(exchange, session.username(), "PASSWORD_CHANGE_REQUIRED_TRIGGERED", "");
        }
        HttpRouter.respondJson(exchange, 200, body);
    }
}