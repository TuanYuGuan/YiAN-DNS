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

import com.example.dns.web.WebAdminServer.AiEngineFacade;
import com.example.dns.web.auth.Resource;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * AI Engine 运行时端点（设置页“特征库版本下拉 + 白名单条目数”数据源）。
 *
 * <ul>
 *   <li>{@code GET /api/v1/ai/engine/status} —— 运行态快照（引擎开关、当前
 *       生效版本、版本偏好、白名单条目数与同步时刻）；
 *       未装配更新器（FREE 档 / AI 关闭）返回 {@code {"available":false}}，200；</li>
 *   <li>{@code GET /api/v1/ai/model/versions} —— 云端特征库版本列表
 *       <b>原样透传</b>（网关持 API Key 代理拉取，控制台零跨域/凭据暴露）；
 *       网络失败返回 {@code {"versions":[]}}，前端下拉自然为空；</li>
 *   <li>{@code POST /api/v1/ai/engine/check} —— 立即触发一轮版本/白名单对齐
 *       （异步，不阻塞响应），管理端“应用版本”后即刻生效入口。</li>
 * </ul>
 *
 * <p><b>鉴权</b>：走 {@code HttpRouter} 全局 session Bearer 防线（与设置/日志
 * 端点同栈），本类不重复实现。</p>
 */
public final class AiEngineController {

    private static final String EMPTY_VERSIONS = "{\"versions\":[]}";

    private final AiEngineFacade facade;
    /** P1-8：操作审计通道（可为 null：未启用持久化/旧装配 → checkNow 不新增埋点）。 */
    private final com.example.dns.storage.AuditLogService auditLog;
    /** P1-8：安全事件过滤器（可为 null）——clientIp 复用 H5 逐跳剥离口径。 */
    private final com.example.dns.web.auth.SecurityAuditFilter securityAudit;
    /** P1-8：等保开关（null 视为关闭 → 不记录，历史行为逐字节不变）。 */
    private final java.util.function.BooleanSupplier level2;

    /** 旧构造（无审计）：未装配站点行为与历史一致。 */
    public AiEngineController(AiEngineFacade facade) {
        this(facade, null, null, null);
    }

    /**
     * 生产装配构造（P1-8）：AI 引擎写操作（立即对齐触发）纳入审计。
     * 只埋点，不改 {@code facade.triggerCheck()} 的推理/对齐逻辑（红线）。
     *
     * @param auditLog      审计 VIP 通道（非阻塞 offer，复用既有哈希链）
     * @param securityAudit 安全过滤器（H5 真实 IP；null → 远端地址）
     * @param level2        合规开关供应器（null/关闭 → 静默）
     */
    public AiEngineController(AiEngineFacade facade,
                              com.example.dns.storage.AuditLogService auditLog,
                              com.example.dns.web.auth.SecurityAuditFilter securityAudit,
                              java.util.function.BooleanSupplier level2) {
        this.facade = facade;
        this.auditLog = auditLog;
        this.securityAudit = securityAudit;
        this.level2 = level2 == null ? () -> false : level2;
    }

    /** P1-8：仅合规开启统一审计出口；AI 引擎写事件与 CONFIG_UPDATE 分列（触发≠配置变更）。 */
    private void audit(HttpExchange exchange, String action, String details) {
        if (auditLog == null || !level2.getAsBoolean()) {
            return;
        }
        String clientIp = securityAudit != null
                ? securityAudit.clientIp(exchange)
                : com.example.dns.web.auth.SecurityAuditFilter.clientIpOf(exchange);
        auditLog.record(com.example.dns.web.http.HttpRouter.operatorOf(exchange), clientIp,
                action, "ai-engine", details);
    }

    /** 注册路由（facade 可为 null，全部端点降级可用）。 */
    public void register(HttpRouter router) {
        router.res("GET", "/api/v1/ai/engine/status", Resource.AI_ENGINE, this::status);
        router.res("GET", "/api/v1/ai/model/versions", Resource.AI_ENGINE, this::versions);
        router.res("POST", "/api/v1/ai/engine/check", Resource.AI_ENGINE, this::checkNow);
    }

    /** 运行态快照：装配缺失时 available:false，前端据此隐藏版本控件。 */
    private void status(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (facade == null) {
            HttpRouter.respondJson(exchange, 200, degraded());
            return;
        }
        Map<String, Object> snapshot;
        try {
            snapshot = facade.status().get();
        } catch (RuntimeException readFailure) {
            snapshot = degraded();
        }
        HttpRouter.respondJson(exchange, 200, snapshot == null ? degraded() : snapshot);
    }

    /** 云端版本列表原样透传（绝不把 API Key 暴露给浏览器侧）。 */
    private void versions(HttpExchange exchange, Map<String, String> query) throws Exception {
        String json;
        try {
            json = facade == null ? EMPTY_VERSIONS : facade.versionsJson().get();
        } catch (RuntimeException failure) {
            json = EMPTY_VERSIONS;
        }
        if (json == null || json.isBlank()) {
            json = EMPTY_VERSIONS;
        }
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    /** 异步触发一轮对齐（版本 + 白名单），立即返回。 */
    private void checkNow(HttpExchange exchange, Map<String, String> query) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        if (facade == null || facade.triggerCheck() == null) {
            body.put("ok", false);
            body.put("reason", "AI Engine 未启用或未绑定 API Key");
            audit(exchange, "AI_ENGINE_CHECK_REJECTED", "AI Engine 未启用或未绑定 API Key");
            HttpRouter.respondJson(exchange, 200, body);
            return;
        }
        try {
            facade.triggerCheck().run();
            body.put("ok", true);
            audit(exchange, "AI_ENGINE_CHECK", "Trigger: manual alignment (版本/白名单对齐已排队)");
        } catch (RuntimeException e) {
            body.put("ok", false);
            body.put("reason", "触发失败: " + e.getMessage());
            // 异常消息截断入审计（防超长/极端载荷；message 不含 API Key——密钥仅在
            // 请求头，云端 URL 无凭据参数），前端仍回显原文（既有行为不变）
            String safe = e.getClass().getSimpleName() + ": "
                    + truncate(String.valueOf(e.getMessage()), 160);
            audit(exchange, "AI_ENGINE_CHECK_REJECTED", "Trigger failed: " + safe);
        }
        HttpRouter.respondJson(exchange, 200, body);
    }

    private static String truncate(String value, int max) {
        return value.length() <= max ? value : value.substring(0, max) + "…";
    }

    /** facade 缺位/读失败降级：结构完整但指标字段一律 null/空串（防伪，绝不携带默认值）。 */
    private static Map<String, Object> degraded() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("available", false);
        out.put("modelVersion", "");
        out.put("accuracy", null);
        out.put("trainSamples", null);
        out.put("releaseDate", "");
        return out;
    }
}