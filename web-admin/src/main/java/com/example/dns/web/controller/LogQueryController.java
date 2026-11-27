/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web.controller;

import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.ErrorLogRecord;
import com.example.dns.storage.ErrorLogService;
import com.example.dns.storage.LogLevel;
import com.example.dns.storage.LogQuery;
import com.example.dns.storage.LogRuntimeSettings;
import com.example.dns.storage.RuntimeLogRecord;
import com.example.dns.storage.SlowLogRecord;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 综合日志查询 API（操作/错误/运行/慢日志）与运行时阈值设置。
 *
 * <ul>
 *   <li>{@code GET /api/v1/logs/{type}}：{@code type} 为 audit/error/runtime/slow，
 *       支持 {@code limit}、{@code offset}、{@code from}、{@code to}（epoch 毫秒）
 *       与 {@code keyword}，返回 {@code {items,total,limit,offset,type}}；</li>
 *   <li>{@code GET /api/v1/logs/settings}：当前错误等级阈值、慢日志阈值与行数上限；</li>
 *   <li>{@code PUT /api/v1/logs/settings}：动态调整阈值（AtomicReference 立即生效，
 *       并写入 {@code log-settings.properties}，不重启服务、不重载配置）。</li>
 * </ul>
 *
 * <p>所有查询严格后端分页（默认 50 条、硬上限 500 条），管理面不会一次性
 * 加载整表导致浏览器卡死。SQLite 未启用时返回 503。</p>
 */
public final class LogQueryController {

    /** 支持的日志类型（路径参数）。 */
    private static final String TYPE_AUDIT = "audit";
    private static final String TYPE_ERROR = "error";
    private static final String TYPE_RUNTIME = "runtime";
    private static final String TYPE_SLOW = "slow";

    private final SqlitePersistenceService persistence;
    private final AuthService auth;

    /**
     * 无鉴权注入构造（测试/嵌入场景，审计用户名记 anonymous）。
     *
     * @param persistence SQLite 持久化服务；null 时查询接口 503
     */
    public LogQueryController(SqlitePersistenceService persistence) {
        this(persistence, null);
    }

    /**
     * 标准构造。
     *
     * @param persistence SQLite 持久化服务
     * @param auth        认证服务（设置变更时解析当前用户），可为 null
     */
    public LogQueryController(SqlitePersistenceService persistence, AuthService auth) {
        this.persistence = persistence;
        this.auth = auth;
    }

    public void register(HttpRouter router) {
        // 显式路由优先于模板：/api/v1/logs/settings 不会被 {type} 捕获
        router.get("/api/v1/logs/settings", this::settings);
        router.put("/api/v1/logs/settings", this::updateSettings);
        router.template("GET", "/api/v1/logs/{type}", this::list);
    }

    /**
     * 分页查询某一类日志。
     */
    private void list(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("STORAGE_DISABLED",
                    "SQLite 持久化未启用，无可查询日志"));
            return;
        }
        String type = normalizeType(query.get("type"));
        LogQuery logQuery = new LogQuery(
                parseLong(query.get("from"), 0L),
                parseLong(query.get("to"), Long.MAX_VALUE),
                query.get("keyword"),
                parseLimit(query.get("limit")),
                parseOffset(query.get("offset")));
        List<Map<String, Object>> items = new ArrayList<>();
        long total;
        try {
            switch (type) {
                case TYPE_AUDIT -> {
                    List<AuditLogRecord> records = persistence.auditLog().query(logQuery);
                    total = persistence.auditLog().count(logQuery);
                    for (AuditLogRecord record : records) {
                        Map<String, Object> item = new LinkedHashMap<>();
                        item.put("timestamp", record.timestampEpochMs());
                        item.put("username", record.username());
                        item.put("clientIp", record.clientIp());
                        item.put("action", record.action());
                        item.put("target", record.target());
                        item.put("details", record.details());
                        items.add(item);
                    }
                }
                case TYPE_ERROR -> {
                    ErrorLogService errorLog = persistence.errorLog();
                    List<ErrorLogRecord> records = errorLog.query(logQuery);
                    total = errorLog.count(logQuery);
                    for (ErrorLogRecord record : records) {
                        Map<String, Object> item = new LinkedHashMap<>();
                        item.put("timestamp", record.timestampEpochMs());
                        item.put("level", record.level());
                        item.put("exceptionClass", record.exceptionClass());
                        item.put("message", record.message());
                        items.add(item);
                    }
                }
                case TYPE_RUNTIME -> {
                    List<RuntimeLogRecord> records = persistence.runtimeLog().query(logQuery);
                    total = persistence.runtimeLog().count(logQuery);
                    for (RuntimeLogRecord record : records) {
                        Map<String, Object> item = new LinkedHashMap<>();
                        item.put("timestamp", record.timestampEpochMs());
                        item.put("eventType", record.eventType());
                        item.put("message", record.message());
                        items.add(item);
                    }
                }
                case TYPE_SLOW -> {
                    List<SlowLogRecord> records = persistence.slowLog().query(logQuery);
                    total = persistence.slowLog().count(logQuery);
                    for (SlowLogRecord record : records) {
                        Map<String, Object> item = new LinkedHashMap<>();
                        item.put("timestamp", record.timestampEpochMs());
                        item.put("clientIp", record.clientIp());
                        item.put("domain", record.domain());
                        item.put("type", record.queryType());
                        item.put("elapsedMs", record.elapsedMs());
                        items.add(item);
                    }
                }
                default -> {
                    HttpRouter.respondJson(exchange, 400, ApiError.of("UNKNOWN_LOG_TYPE",
                            "未知日志类型: " + query.get("type") + "（仅支持 audit/error/runtime/slow）"));
                    return;
                }
            }
        } catch (SQLException e) {
            HttpRouter.respondJson(exchange, 500, ApiError.of("LOG_QUERY_FAILED",
                    "日志查询失败: " + e.getMessage()));
            return;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", type);
        body.put("items", items);
        body.put("total", total);
        body.put("limit", logQuery.limit());
        body.put("offset", logQuery.offset());
        HttpRouter.respondJson(exchange, 200, body);
    }

    /** 读取当前阈值与行数上限。 */
    private void settings(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("STORAGE_DISABLED",
                    "SQLite 持久化未启用，无日志设置"));
            return;
        }
        HttpRouter.respondJson(exchange, 200, settingsBody(persistence));
    }

    /**
     * 动态调整阈值：校验 → 落盘 → 更新 AtomicReference。
     * 落盘失败返回 500 且内存值不变（页面显示与实际生效保持一致）。
     */
    private void updateSettings(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("STORAGE_DISABLED",
                    "SQLite 持久化未启用，无日志设置"));
            return;
        }
        Map<String, Object> patch;
        try {
            patch = JsonSupport.readMap(exchange.getRequestBody());
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON 对象"));
            return;
        }
        if (patch == null || patch.isEmpty()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST", "设置内容不能为空"));
            return;
        }
        LogLevel level = null;
        if (patch.containsKey("errorLogThreshold")) {
            String raw = patch.get("errorLogThreshold") == null
                    ? "" : String.valueOf(patch.get("errorLogThreshold"));
            level = LogLevel.parse(raw);
            if (level == null) {
                HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_LOG_LEVEL",
                        "错误等级阈值仅支持 WARN/ERROR/FATAL: " + raw));
                return;
            }
        }
        Long slowThresholdMs = null;
        if (patch.containsKey("slowLogThresholdMs")) {
            Object raw = patch.get("slowLogThresholdMs");
            long parsed;
            try {
                parsed = raw instanceof Number number
                        ? number.longValue() : Long.parseLong(String.valueOf(raw).trim());
            } catch (NumberFormatException e) {
                HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_SLOW_THRESHOLD",
                        "慢日志阈值必须是整数毫秒"));
                return;
            }
            if (parsed < LogRuntimeSettings.MIN_SLOW_THRESHOLD_MS
                    || parsed > LogRuntimeSettings.MAX_SLOW_THRESHOLD_MS) {
                HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_SLOW_THRESHOLD",
                        "慢日志阈值需在 " + LogRuntimeSettings.MIN_SLOW_THRESHOLD_MS
                                + "~" + LogRuntimeSettings.MAX_SLOW_THRESHOLD_MS + "ms 之间"));
                return;
            }
            slowThresholdMs = parsed;
        }
        if (level == null && slowThresholdMs == null) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "至少提供 errorLogThreshold 或 slowLogThresholdMs"));
            return;
        }
        try {
            persistence.logSettings().update(level, slowThresholdMs);
        } catch (IOException e) {
            HttpRouter.respondJson(exchange, 500, ApiError.of("LOG_SETTINGS_PERSIST_FAILED",
                    "日志设置写入失败: " + e.getMessage()));
            return;
        }
        // 审计留痕：谁在什么 IP 调整了日志阈值
        String details = "errorLogThreshold=" + persistence.logSettings().errorThreshold().name()
                + "; slowLogThresholdMs=" + persistence.logSettings().slowThresholdMs();
        persistence.auditLog().record(currentUsername(exchange), remoteIp(exchange),
                "LOG_SETTINGS_UPDATE", "logs", details);
        HttpRouter.respondJson(exchange, 200, settingsBody(persistence));
    }

    private static Map<String, Object> settingsBody(SqlitePersistenceService persistence) {
        Map<String, Object> limits = new LinkedHashMap<>();
        limits.put("errorLogs", persistence.errorLogMaxRows());
        limits.put("slowLogs", persistence.slowLogMaxRows());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("errorLogThreshold", persistence.logSettings().errorThreshold().name());
        body.put("slowLogThresholdMs", persistence.logSettings().slowThresholdMs());
        body.put("limits", limits);
        return body;
    }

    private String currentUsername(HttpExchange exchange) {
        if (auth == null) {
            return "anonymous";
        }
        AuthService.Session session = auth.validate(HttpRouter.bearerToken(exchange));
        return session == null ? "anonymous" : session.username();
    }

    /** 管理面客户端 IP（配置修改审计列 client_ip 使用）。 */
    static String remoteIp(HttpExchange exchange) {
        return exchange.getRemoteAddress() == null
                ? "" : exchange.getRemoteAddress().getAddress().getHostAddress();
    }

    private static String normalizeType(String raw) {
        return raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
    }

    private static long parseLong(String raw, long fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int parseLimit(String raw) {
        if (raw == null || raw.isBlank()) {
            return LogQuery.DEFAULT_LIMIT;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return LogQuery.DEFAULT_LIMIT;
        }
    }

    private static int parseOffset(String raw) {
        if (raw == null || raw.isBlank()) {
            return 0;
        }
        try {
            return Math.max(0, Integer.parseInt(raw.trim()));
        } catch (NumberFormatException e) {
            return 0;
        }
    }
}