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

import com.example.dns.storage.SysTokenRecord;
import com.example.dns.storage.SysUserRecord;
import com.example.dns.web.auth.PermissionService;
import com.example.dns.web.auth.Role;
import com.example.dns.web.auth.UserService;
import com.example.dns.web.dto.AdminUserDtos;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpExchange;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 用户与 API Token 管理控制器（仅 SUPER_ADMIN）。
 * <ul>
 *   <li>GET/POST /api/v1/admin/users：列用户 / 新建用户；</li>
 *   <li>PUT/DELETE /api/v1/admin/users/{id}：改角色状态 / 删除（admin 不可删）；</li>
 *   <li>GET/POST /api/v1/admin/users/{id}/tokens：列 Token / 生成（明文仅一次）；</li>
 *   <li>DELETE /api/v1/admin/users/{id}/tokens/{tokenId}：撤销 Token。</li>
 * </ul>
 * 所有操作的真实操作人经 {@link HttpRouter#operatorOf} 解析后写入审计（由 UserService 完成）。
 */
public final class UserController {

    private final UserService userService;
    /** 细粒度权限服务（可为 null：无 SQLite 时权限接口返回 503）。 */
    private final PermissionService permissionService;
    /** 安全事件审计过滤器（可为 null：未启用持久化时策略拒绝不留痕）。 */
    private final com.example.dns.web.auth.SecurityAuditFilter securityAudit;
    /** 等保二级开关供应器（H7：策略拒绝审计仅合规开启时记录；null 视为关闭）。 */
    private final java.util.function.BooleanSupplier level2;

    public UserController(UserService userService) {
        this(userService, null);
    }

    public UserController(UserService userService, PermissionService permissionService) {
        this(userService, permissionService, null, null);
    }

    /**
     * 注入安全审计与合规开关（生产装配使用；H7 策略拒绝留痕）。
     *
     * @param securityAudit 安全事件审计过滤器（可为 null）
     * @param level2        合规开关供应器（可为 null，视为关闭 → 不新增审计）
     */
    public UserController(UserService userService, PermissionService permissionService,
                          com.example.dns.web.auth.SecurityAuditFilter securityAudit,
                          java.util.function.BooleanSupplier level2) {
        this.userService = userService;
        this.permissionService = permissionService;
        this.securityAudit = securityAudit;
        this.level2 = level2 == null ? () -> false : level2;
    }

    /**
     * H7（仅合规开启）：用户管理写操作的策略拒绝统一留痕（POLICY_REJECTED）。
     * 合规关闭时整段不进入——不新增审计，历史行为逐字节不变。
     */
    private void auditPolicyRejected(HttpExchange exchange, String code, String detail) {
        if (level2.getAsBoolean() && securityAudit != null) {
            securityAudit.onPolicyRejected(exchange, HttpRouter.operatorOf(exchange),
                    code, detail);
        }
    }

    public void register(HttpRouter router) {
        router.superAdmin("GET", "/api/v1/admin/users", this::listUsers);
        router.superAdmin("POST", "/api/v1/admin/users", this::createUser);
        router.superAdminTemplate("PUT", "/api/v1/admin/users/{id}", this::updateUser);
        router.superAdminTemplate("PUT", "/api/v1/admin/users/{id}/password", this::resetPassword);
        router.superAdminTemplate("DELETE", "/api/v1/admin/users/{id}", this::deleteUser);
        router.superAdminTemplate("GET", "/api/v1/admin/users/{id}/tokens", this::listTokens);
        router.superAdminTemplate("POST", "/api/v1/admin/users/{id}/tokens", this::createToken);
        router.superAdminTemplate("DELETE", "/api/v1/admin/users/{id}/tokens/{tokenId}",
                this::revokeToken);
        router.superAdminTemplate("GET", "/api/v1/admin/users/{id}/permissions",
                this::getPermissions);
        router.superAdminTemplate("PUT", "/api/v1/admin/users/{id}/permissions",
                this::setPermissions);
    }

    private void listUsers(HttpExchange exchange, Map<String, String> query) throws Exception {
        List<AdminUserDtos.UserDto> users = new ArrayList<>();
        try {
            for (SysUserRecord record : userService.listUsers()) {
                users.add(AdminUserDtos.UserDto.of(record));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("查询用户列表失败", e);
        }
        HttpRouter.respondJson(exchange, 200, Map.of("users", users));
    }

    private void createUser(HttpExchange exchange, Map<String, String> query) throws Exception {
        AdminUserDtos.CreateUserRequest request;
        try {
            request = JsonSupport.read(exchange.getRequestBody(),
                    AdminUserDtos.CreateUserRequest.class);
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON"));
            return;
        }
        if (request == null) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST", "请求体不能为空"));
            return;
        }
        try {
            long id = userService.createUser(HttpRouter.operatorOf(exchange), request.username(),
                    request.password(), request.role(), request.mustChange());
            HttpRouter.respondJson(exchange, 201,
                    AdminUserDtos.UserDto.of(userService.getUser(id)));
        } catch (IllegalArgumentException e) {
            auditPolicyRejected(exchange, "INVALID_USER", e.getMessage());
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_USER", e.getMessage()));
        }
    }

    private void updateUser(HttpExchange exchange, Map<String, String> query) throws Exception {
        Long id = parseId(exchange, query, "id");
        if (id == null) {
            return;
        }
        AdminUserDtos.UpdateUserRequest request;
        try {
            request = JsonSupport.read(exchange.getRequestBody(),
                    AdminUserDtos.UpdateUserRequest.class);
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON"));
            return;
        }
        try {
            userService.updateUser(HttpRouter.operatorOf(exchange), id,
                    request == null ? null : request.role(),
                    request == null ? null : request.status(),
                    request == null ? null : request.username());
            HttpRouter.respondJson(exchange, 200,
                    AdminUserDtos.UserDto.of(userService.getUser(id)));
        } catch (IllegalArgumentException e) {
            auditPolicyRejected(exchange, "INVALID_USER", e.getMessage());
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_USER", e.getMessage()));
        }
    }

    private void resetPassword(HttpExchange exchange, Map<String, String> query) throws Exception {
        Long id = parseId(exchange, query, "id");
        if (id == null) {
            return;
        }
        AdminUserDtos.ResetPasswordRequest request;
        try {
            request = JsonSupport.read(exchange.getRequestBody(),
                    AdminUserDtos.ResetPasswordRequest.class);
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON"));
            return;
        }
        if (request == null || request.newPassword() == null) {
            HttpRouter.respondJson(exchange, 400,
                    ApiError.of("BAD_REQUEST", "newPassword 不能为空"));
            return;
        }
        try {
            userService.resetPassword(HttpRouter.operatorOf(exchange), id, request.newPassword());
            HttpRouter.respondJson(exchange, 200, Map.of("reset", true));
        } catch (IllegalArgumentException e) {
            auditPolicyRejected(exchange, "INVALID_PASSWORD", e.getMessage());
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_PASSWORD", e.getMessage()));
        }
    }

    private void deleteUser(HttpExchange exchange, Map<String, String> query) throws Exception {        Long id = parseId(exchange, query, "id");
        if (id == null) {
            return;
        }
        try {
            userService.deleteUser(HttpRouter.operatorOf(exchange), id);
            HttpRouter.respondJson(exchange, 200, Map.of("deleted", true));
        } catch (IllegalArgumentException e) {
            auditPolicyRejected(exchange, "INVALID_USER", e.getMessage());
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_USER", e.getMessage()));
        }
    }

    private void listTokens(HttpExchange exchange, Map<String, String> query) throws Exception {
        Long userId = parseId(exchange, query, "id");
        if (userId == null) {
            return;
        }
        try {
            List<AdminUserDtos.TokenDto> tokens = new ArrayList<>();
            for (SysTokenRecord record : userService.listTokens(userId)) {
                tokens.add(AdminUserDtos.TokenDto.of(record));
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("tokens", tokens);
            HttpRouter.respondJson(exchange, 200, body);
        } catch (SQLException e) {
            throw new IllegalStateException("查询 Token 列表失败", e);
        }
    }

    private void createToken(HttpExchange exchange, Map<String, String> query) throws Exception {
        Long userId = parseId(exchange, query, "id");
        if (userId == null) {
            return;
        }
        AdminUserDtos.CreateTokenRequest request;
        try {
            request = JsonSupport.read(exchange.getRequestBody(),
                    AdminUserDtos.CreateTokenRequest.class);
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON"));
            return;
        }
        if (request == null) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST", "请求体不能为空"));
            return;
        }
        try {
            UserService.TokenIssued issued = userService.issueToken(HttpRouter.operatorOf(exchange),
                    userId, request.tokenName(), request.expiresAt());
            HttpRouter.respondJson(exchange, 201, AdminUserDtos.TokenCreatedDto.of(issued));
        } catch (IllegalArgumentException e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_TOKEN", e.getMessage()));
        }
    }

    private void revokeToken(HttpExchange exchange, Map<String, String> query) throws Exception {
        Long userId = parseId(exchange, query, "id");
        if (userId == null) {
            return;
        }
        Long tokenId = parseId(exchange, query, "tokenId");
        if (tokenId == null) {
            return;
        }
        try {
            boolean revoked = userService.revokeToken(HttpRouter.operatorOf(exchange),
                    userId, tokenId);
            HttpRouter.respondJson(exchange, 200, Map.of("revoked", revoked));
        } catch (IllegalArgumentException e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_TOKEN", e.getMessage()));
        }
    }

    /** 解析路径参数中的数字 id；非法时写出 400 并返回 null（调用方立即返回）。 */
    private Long parseId(HttpExchange exchange, Map<String, String> query, String name)
            throws Exception {
        String raw = query.get(name);
        try {
            return Long.parseLong(raw == null ? "" : raw.trim());
        } catch (NumberFormatException e) {
            HttpRouter.respondJson(exchange, 400,
                    ApiError.of("INVALID_ID", "路径参数 " + name + " 必须为数字"));
            return null;
        }
    }

    /** 查询某用户权限覆盖 + 有效权限（权限配置对话框回显）。 */
    private void getPermissions(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (permissionService == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("PERMISSION_UNAVAILABLE", "当前运行模式不支持细粒度权限"));
            return;
        }
        Long userId = parseId(exchange, query, "id");
        if (userId == null) {
            return;
        }
        SysUserRecord user = userService.getUser(userId);
        if (user == null) {
            HttpRouter.respondJson(exchange, 404, ApiError.of("USER_NOT_FOUND", "用户不存在"));
            return;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("username", user.username());
        body.put("role", user.role());
        body.put("overrides", permissionService.rawOverrides(user.username()));
        body.put("effective",
                permissionService.effectiveAll(user.username(), Role.parse(user.role())));
        HttpRouter.respondJson(exchange, 200, body);
    }

    /** 保存某用户权限覆盖（仅 SUPER_ADMIN；校验不超角色上限并写审计）。 */
    private void setPermissions(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (permissionService == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("PERMISSION_UNAVAILABLE", "当前运行模式不支持细粒度权限"));
            return;
        }
        Long userId = parseId(exchange, query, "id");
        if (userId == null) {
            return;
        }
        SysUserRecord user = userService.getUser(userId);
        if (user == null) {
            HttpRouter.respondJson(exchange, 404, ApiError.of("USER_NOT_FOUND", "用户不存在"));
            return;
        }
        Map<String, Object> body;
        try {
            body = JsonSupport.readMap(exchange.getRequestBody());
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON"));
            return;
        }
        Object permsObj = body == null ? null : body.get("permissions");
        if (!(permsObj instanceof Map<?, ?>)) {
            HttpRouter.respondJson(exchange, 400,
                    ApiError.of("BAD_REQUEST", "permissions 必须为对象"));
            return;
        }
        Map<String, String> perms = new LinkedHashMap<>();
        ((Map<?, ?>) permsObj).forEach((key, value) ->
                perms.put(String.valueOf(key), value == null ? null : String.valueOf(value)));
        try {
            permissionService.saveOverrides(HttpRouter.operatorOf(exchange),
                    user.username(), perms);
            HttpRouter.respondJson(exchange, 200, Map.of("saved", true));
        } catch (IllegalArgumentException e) {
            HttpRouter.respondJson(exchange, 400,
                    ApiError.of("INVALID_PERMISSION", e.getMessage()));
        }
    }
}