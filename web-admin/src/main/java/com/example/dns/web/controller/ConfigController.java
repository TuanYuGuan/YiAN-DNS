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

import com.example.dns.config.ConfigPersistenceException;
import com.example.dns.config.ConfigValidationException;
import com.example.dns.config.DnsConfigManager;
import com.example.dns.storage.AuditLogService;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.auth.Resource;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.ConfigUpdateResponse;
import com.example.dns.web.dto.ValidationError;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpExchange;


import java.util.Map;

/**
 * 配置控制器：GET /api/config 当前配置树；PUT /api/config patch 深合并入运行时覆盖层（原子校验）。
 * 校验失败返回 400 + 字段级 errors，current 保持不变。
 * <p>
 * SQLite 持久化改造：配置修改（成功/校验失败/写盘失败）经 {@link AuditLogService}
 * 异步写 audit_logs 表，target 为 patch 顶层键集合，username 取当前会话。
 */
public final class ConfigController {

    private final DnsConfigManager configManager;
    private final AuthService auth;
    private final AuditLogService auditLog;

    public ConfigController(DnsConfigManager configManager) {
        this(configManager, null, null);
    }

    /**
     * 带审计注入的构造器。
     *
     * @param configManager 配置管理器
     * @param auth          认证服务（解析当前操作用户），可为 null
     * @param auditLog      操作日志服务，可为 null（未启用持久化）
     */
    public ConfigController(DnsConfigManager configManager, AuthService auth, AuditLogService auditLog) {
        this.configManager = configManager;
        this.auth = auth;
        this.auditLog = auditLog;
    }

    public void register(HttpRouter router) {
        router.res("GET", "/api/config", Resource.CONFIG, this::current);
        router.res("PUT", "/api/config", Resource.CONFIG, this::update);
    }

    private void current(HttpExchange exchange, Map<String, String> query) throws Exception {
        HttpRouter.respondJson(exchange, 200, sanitize(configManager.current().toTree()));
    }

    @SuppressWarnings("unchecked")
    private void update(HttpExchange exchange, Map<String, String> query) throws Exception {
        Map<String, Object> patch;
        try {
            patch = JsonSupport.readMap(exchange.getRequestBody());
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON 对象"));
            return;
        }
        if (patch == null || patch.isEmpty()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST", "patch 不能为空"));
            return;
        }
        // 凭据不可经配置 API 修改：剥离 web.adminPassword（改密走 /api/auth/change-password）
        stripPasswordFromPatch(patch);
        try {
            configManager.updateOverlay(patch);
            recordAudit(exchange, patch, "CONFIG_UPDATE", "");
            HttpRouter.respondJson(exchange, 200,
                    ConfigUpdateResponse.ok(sanitize(configManager.current().toTree())));
        } catch (ConfigValidationException e) {
            recordAudit(exchange, patch, "CONFIG_REJECTED", "validation: " + summarize(e));
            HttpRouter.respondJson(exchange, 400,
                    ConfigUpdateResponse.failed(ValidationError.fromConfigErrors(e.errors())));
        } catch (ConfigPersistenceException e) {
            // 详细原因（磁盘 IO 异常可能含绝对路径）只进审计落库，绝不回显前端（信息泄露红线）
            recordAudit(exchange, patch, "CONFIG_PERSIST_FAILED", "error: " + e.getMessage());
            HttpRouter.respondJson(exchange, 500, ApiError.of("PERSIST_FAILED",
                    "配置持久化失败(" + e.getClass().getSimpleName() + ")"));
        }
    }

    /** 提取 patch 顶层键与操作用户，写一条审计日志（服务未启用时静默）。 */
    private void recordAudit(HttpExchange exchange, Map<String, Object> patch,
                             String action, String note) {
        if (auditLog == null) {
            return;
        }
        auditLog.record(currentUsername(exchange), remoteIp(exchange), action,
                String.join(",", patch.keySet()), note);
    }

    /** API 输出脱敏：web.adminPassword 属凭据，明文/哈希一律不下发前端。 */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> sanitize(Map<String, Object> tree) {
        Object web = tree.get("web");
        if (web instanceof Map<?, ?> webMap) {
            ((Map<String, Object>) webMap).put("adminPassword", "******");
        }
        return tree;
    }

    /** 从配置更新 patch 中剥离 web.adminPassword（凭据只能走改密接口，不能经配置 API 写）。 */
    @SuppressWarnings("unchecked")
    private static void stripPasswordFromPatch(Map<String, Object> patch) {
        Object web = patch.get("web");
        if (web instanceof Map<?, ?> webMap) {
            ((Map<String, Object>) webMap).remove("adminPassword");
        }
    }

    /** 管理面客户端 IP。 */
    private static String remoteIp(HttpExchange exchange) {
        return exchange.getRemoteAddress() == null
                ? "" : exchange.getRemoteAddress().getAddress().getHostAddress();
    }

    private String currentUsername(HttpExchange exchange) {
        if (auth == null) {
            return "anonymous";
        }
        AuthService.Session session = auth.validate(HttpRouter.bearerToken(exchange));
        return session == null ? "anonymous" : session.username();
    }

    private static String summarize(ConfigValidationException e) {
        StringBuilder sb = new StringBuilder();
        e.errors().forEach(error -> sb.append(error.path()).append("; "));
        return sb.toString();
    }
}