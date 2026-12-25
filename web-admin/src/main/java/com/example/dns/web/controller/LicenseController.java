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
import com.example.dns.web.auth.Resource;
import com.example.dns.web.auth.SecurityAuditFilter;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.example.dns.web.license.ApiAutoUpdater;
import com.example.dns.web.license.ApiLicenseClient;
import com.example.dns.web.license.ApiRuleSourceManager;
import com.example.dns.web.license.CatalogSource;
import com.example.dns.web.license.LicenseInfo;
import com.example.dns.web.license.LicenseSettings;
import com.example.dns.web.license.LicenseSettingsStore;
import com.example.dns.web.license.TelemetryReporter;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 授权与源拦截列表 API（均需 Bearer Token，鉴权闸门在 {@link HttpRouter}）：
 *
 * <ul>
 *   <li>GET  /api/v1/license/status —— 本地绑定的授权状态（API Key → API-Server 查询）；</li>
 *   <li>PUT  /api/v1/license/key —— 保存/清除 API Key（保存前先向 API-Server 验证）；</li>
 *   <li>PUT  /api/v1/license/telemetry —— 遥测开关（默认开，等保二级默认关，热生效）；</li>
 *   <li>PUT  /api/v1/license/notice —— 首次登录隐私说明已告知状态；</li>
 *   <li>GET  /api/v1/license/sources —— 按 API Key 拉取源列表并叠加本地加载状态；</li>
 *   <li>POST /api/v1/license/sources/{sourceId}/enable —— 开启并加载规则；</li>
 *   <li>POST /api/v1/license/sources/{sourceId}/disable —— 关闭并立即卸载规则。</li>
 * </ul>
 *
 * <p>授权失效（401）时<b>保留已加载规则</b>，仅停止刷新/新增（可用性优先）。</p>
 */
public final class LicenseController {

    private static final int MAX_BODY_BYTES = 64 * 1024;

    private final LicenseSettingsStore settings;
    private final ApiLicenseClient client;
    private final ApiRuleSourceManager sources;
    private final TelemetryReporter telemetryReporter;
    private final ApiAutoUpdater autoUpdater;
    private final AuditLogService auditLog;
    private final SecurityAuditFilter securityAudit;
    private final java.util.function.BooleanSupplier level2;

    /**
     * 兼容构造（无遥测上报器）：{@code /telemetry/report} 端点返回 503。
     */
    public LicenseController(LicenseSettingsStore settings, ApiLicenseClient client,
                             ApiRuleSourceManager sources) {
        this(settings, client, sources, null, null, null, null, () -> false);
    }

    public LicenseController(LicenseSettingsStore settings, ApiLicenseClient client,
                             ApiRuleSourceManager sources, TelemetryReporter telemetryReporter) {
        this(settings, client, sources, telemetryReporter, null, null, null, () -> false);
    }

    public LicenseController(LicenseSettingsStore settings, ApiLicenseClient client,
                             ApiRuleSourceManager sources, TelemetryReporter telemetryReporter,
                             ApiAutoUpdater autoUpdater) {
        this(settings, client, sources, telemetryReporter, autoUpdater,
                null, null, () -> false);
    }

    /** 完整装配：等保二级下遥测开关变更经 {@link AuditLogService} 留痕。 */
    public LicenseController(LicenseSettingsStore settings, ApiLicenseClient client,
                             ApiRuleSourceManager sources, TelemetryReporter telemetryReporter,
                             ApiAutoUpdater autoUpdater, AuditLogService auditLog,
                             SecurityAuditFilter securityAudit,
                             java.util.function.BooleanSupplier level2) {
        this.settings = settings;
        this.client = client;
        this.sources = sources;
        this.telemetryReporter = telemetryReporter;
        this.autoUpdater = autoUpdater;
        this.auditLog = auditLog;
        this.securityAudit = securityAudit;
        this.level2 = level2 == null ? () -> false : level2;
    }

    public void register(HttpRouter router) {
        router.res("GET", "/api/v1/license/status", Resource.LICENSE, this::status);
        router.res("PUT", "/api/v1/license/key", Resource.LICENSE, this::updateKey);
        router.res("PUT", "/api/v1/license/telemetry", Resource.LICENSE, this::updateTelemetry);
        router.res("PUT", "/api/v1/license/notice", Resource.LICENSE, this::updateNotice);
        router.res("POST", "/api/v1/license/telemetry/report", Resource.LICENSE, this::reportTelemetryNow);
        router.res("GET", "/api/v1/license/sources", Resource.LICENSE, this::listSources);
        router.resTemplate("POST", "/api/v1/license/sources/{sourceId}/enable", Resource.LICENSE, this::enable);
        router.resTemplate("POST", "/api/v1/license/sources/{sourceId}/disable", Resource.LICENSE, this::disable);
        router.res("GET", "/api/v1/license/sources/auto-update", Resource.LICENSE, this::getAutoUpdate);
        router.res("PUT", "/api/v1/license/sources/auto-update", Resource.LICENSE, this::putAutoUpdate);
        router.res("POST", "/api/v1/license/sources/refresh-now", Resource.LICENSE, this::refreshNow);
    }

    // ===== 上游拦截源自动更新（网关本机侧，2026-12-03 需求 B） =====

    /** GET：回显 {@code {enabled, intervalDays, lastRunAt}}；未装配返回默认关。 */
    private void getAutoUpdate(HttpExchange exchange, Map<String, String> query)
            throws IOException {
        ApiAutoUpdater.Config config = autoUpdater == null
                ? ApiAutoUpdater.Config.defaults() : autoUpdater.config();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("enabled", config.enabled());
        out.put("intervalDays", config.intervalDays());
        out.put("lastRunAt", config.lastRunAt());
        HttpRouter.respondJson(exchange, 200, out);
    }

    /** PUT：body {@code {"enabled":bool,"intervalDays":1|7|30|90|180}}；非法周期 400。 */
    private void putAutoUpdate(HttpExchange exchange, Map<String, String> query)
            throws IOException {
        if (autoUpdater == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("AUTO_UPDATE_UNAVAILABLE",
                    "上游拦截源自动更新组件未装配"));
            return;
        }
        JsonNode body = readJson(exchange);
        if (body == null || !body.has("enabled") || !body.has("intervalDays")
                || !body.get("enabled").isBoolean() || !body.get("intervalDays").isInt()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "请求体需包含布尔 enabled 与整数 intervalDays"));
            return;
        }
        boolean enabled = body.get("enabled").asBoolean();
        int intervalDays = body.get("intervalDays").asInt();
        if (!ApiAutoUpdater.ALLOWED_INTERVALS.contains(intervalDays)) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_INTERVAL",
                    "周期仅支持 1/7/30/90/180 天"));
            return;
        }
        try {
            autoUpdater.update(enabled, intervalDays);
        } catch (IllegalArgumentException invalid) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_INTERVAL",
                    "周期仅支持 1/7/30/90/180 天"));
            return;
        } catch (IOException persistFailure) {
            respondPersistFailure(exchange);
            return;
        }
        ApiAutoUpdater.Config saved = autoUpdater.config();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("enabled", saved.enabled());
        out.put("intervalDays", saved.intervalDays());
        out.put("lastRunAt", saved.lastRunAt());
        HttpRouter.respondJson(exchange, 200, out);
    }

    /** POST：手动触发一轮刷新（异步，立即返回）。 */
    private void refreshNow(HttpExchange exchange, Map<String, String> query)
            throws IOException {
        Map<String, Object> out = new LinkedHashMap<>();
        if (autoUpdater == null) {
            out.put("ok", false);
            out.put("reason", "上游拦截源组件未装配");
            HttpRouter.respondJson(exchange, 200, out);
            return;
        }
        autoUpdater.triggerNow();
        out.put("ok", true);
        out.put("message", "已触发上游拦截源同步，稍后刷新列表查看状态");
        HttpRouter.respondJson(exchange, 200, out);
    }

    // ===== GET /api/v1/license/status =====

    private void status(HttpExchange exchange, Map<String, String> query) throws IOException {
        LicenseSettings current = settings.current();
        if (!current.hasApiKey()) {
            HttpRouter.respondJson(exchange, 200, statusPayload(current, null, null));
            return;
        }
        try {
            ApiLicenseClient.ApiResult<LicenseInfo> result = client.fetchLicense(current.apiKey());
            if (result.ok() && result.value() != null) {
                HttpRouter.respondJson(exchange, 200, statusPayload(current, result.value(), null));
                return;
            }
            if (result.status() == 401) {
                HttpRouter.respondJson(exchange, 200, statusPayload(current, null,
                        "授权无效或已过期"));
                return;
            }
            HttpRouter.respondJson(exchange, 502, ApiError.of("LICENSE_UNAVAILABLE",
                    "授权服务器返回 HTTP " + result.status()));
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                respondAfterInterruption(exchange, 502, ApiError.of("LICENSE_UNREACHABLE",
                        "无法连接授权服务器"));
                return;
            }
            HttpRouter.respondJson(exchange, 502, ApiError.of("LICENSE_UNREACHABLE",
                    "无法连接授权服务器"));
        }
    }

    // ===== PUT /api/v1/license/key =====

    private void updateKey(HttpExchange exchange, Map<String, String> query) throws IOException {
        JsonNode body = readJson(exchange);
        if (body == null || !body.has("apiKey")) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "请求体缺少 apiKey 字段"));
            return;
        }
        String apiKey = body.get("apiKey").asText("").trim();
        if (apiKey.isEmpty()) {
            if (!settings.update("", null)) {
                respondPersistFailure(exchange);
                return;
            }
            HttpRouter.respondJson(exchange, 200, statusPayload(settings.current(), null, null));
            return;
        }
        try {
            ApiLicenseClient.ApiResult<LicenseInfo> result = client.fetchLicense(apiKey);
            if (result.status() == 401) {
                HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_API_KEY",
                        "API Key 无效或已过期"));
                return;
            }
            if (!result.ok() || result.value() == null) {
                HttpRouter.respondJson(exchange, 502, ApiError.of("LICENSE_UNAVAILABLE",
                        "授权服务器返回 HTTP " + result.status()));
                return;
            }
            if (!settings.update(apiKey, null)) {
                respondPersistFailure(exchange);
                return;
            }
            HttpRouter.respondJson(exchange, 200,
                    statusPayload(settings.current(), result.value(), null));
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                respondAfterInterruption(exchange, 502, ApiError.of("LICENSE_UNREACHABLE",
                        "无法连接授权服务器"));
                return;
            }
            HttpRouter.respondJson(exchange, 502, ApiError.of("LICENSE_UNREACHABLE",
                    "无法连接授权服务器"));
        }
    }

    // ===== PUT /api/v1/license/telemetry =====

    /**
     * 遥测一键开关（社区版与授权版一致，热生效、无需重启）。
     *
     * <p>写盘成功后同步调用 {@link TelemetryReporter#applySettings()}：
     * 关闭态立即撤销调度并静默在途上报，本响应返回后保证零字节外发。</p>
     */
    private void updateTelemetry(HttpExchange exchange, Map<String, String> query)
            throws IOException {
        JsonNode body = readJson(exchange);
        if (body == null || !body.has("enabled") || !body.get("enabled").isBoolean()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "请求体需包含布尔 enabled 字段"));
            return;
        }
        boolean enabled = body.get("enabled").asBoolean();
        if (!settings.update(null, enabled)) {
            respondPersistFailure(exchange);
            return;
        }
        if (telemetryReporter != null) {
            telemetryReporter.applySettings();
        }
        audit(exchange, enabled ? "TELEMETRY_ENABLED" : "TELEMETRY_DISABLED",
                "telemetry", "Action: set, Enabled: " + enabled);
        HttpRouter.respondJson(exchange, 200, Map.of(
                "telemetryEnabled", settings.current().telemetryEnabled()));
    }

    // ===== PUT /api/v1/license/notice =====

    /** 首次登录隐私说明已告知状态（按实例，用户确认后只弹一次）。 */
    private void updateNotice(HttpExchange exchange, Map<String, String> query)
            throws IOException {
        JsonNode body = readJson(exchange);
        if (body == null || !body.has("telemetryNoticeSeen")
                || !body.get("telemetryNoticeSeen").isBoolean()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "请求体需包含布尔 telemetryNoticeSeen 字段"));
            return;
        }
        if (!settings.update(null, null, body.get("telemetryNoticeSeen").asBoolean())) {
            respondPersistFailure(exchange);
            return;
        }
        HttpRouter.respondJson(exchange, 200, Map.of(
                "telemetryNoticeSeen", settings.current().telemetryNoticeSeen()));
    }

    // ===== POST /api/v1/license/telemetry/report =====

    /**
     * 立即执行一次遥测上报（不等 15 分钟周期），返回授权服务器状态码。
     *
     * <p>社区版（未绑定 API Key）匿名上报；授权版携带 Bearer；任一版本关闭遥测均返回 400
     * {@code TELEMETRY_DISABLED} 且不触达网络。授权版 Key 失效（401/403）时由
     * {@link TelemetryReporter} 自动降级为匿名上报，响应 {@code degraded=true} 供前端提示。</p>
     */
    private void reportTelemetryNow(HttpExchange exchange, Map<String, String> query)
            throws IOException {
        if (telemetryReporter == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("TELEMETRY_UNAVAILABLE", "遥测上报器未装配"));
            return;
        }
        LicenseSettings current = settings.current();
        if (!current.telemetryEnabled()) {
            HttpRouter.respondJson(exchange, 400,
                    ApiError.of("TELEMETRY_DISABLED", "遥测未开启，请先打开“允许遥测”"));
            return;
        }
        try {
            TelemetryReporter.ReportOutcome outcome = telemetryReporter.reportNowDetailed();
            if (outcome.accepted()) {
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("reported", true);
                payload.put("status", outcome.status());
                payload.put("anonymous", outcome.anonymous());
                payload.put("degraded", outcome.degraded());
                if (outcome.degraded()) {
                    payload.put("message", "API Key 无效或已过期，已自动降级为匿名上报");
                }
                HttpRouter.respondJson(exchange, 202, payload);
                return;
            }
            if (outcome.status() == 0) {
                // 未发起请求（快照为空等边界）：语义化返回，便于前端提示
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("reported", false);
                payload.put("status", 0);
                payload.put("anonymous", outcome.anonymous());
                payload.put("degraded", false);
                HttpRouter.respondJson(exchange, 200, payload);
                return;
            }
            HttpRouter.respondJson(exchange, 502,
                    ApiError.of("TELEMETRY_REJECTED", "授权服务器返回 HTTP " + outcome.status()));
        } catch (Exception e) {
            // reportNowDetailed() 声明 throws Exception（含网络 IOException 与中断）
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            HttpRouter.respondJson(exchange, 502,
                    ApiError.of("TELEMETRY_UNREACHABLE", "无法连接授权服务器"));
        }
    }

    // ===== GET /api/v1/license/sources =====

    private void listSources(HttpExchange exchange, Map<String, String> query) throws IOException {
        LicenseSettings current = settings.current();
        if (!current.hasApiKey()) {
            HttpRouter.respondJson(exchange, 200, sourcesPayload(
                    sources.views(), "未配置 API Key，仅显示本地已缓存列表"));
            return;
        }
        try {
            ApiLicenseClient.ApiResult<List<CatalogSource>> result =
                    client.fetchCatalog(current.apiKey());
            if (result.ok()) {
                sources.refreshCatalog(result.value());
                HttpRouter.respondJson(exchange, 200, sourcesPayload(sources.views(), null));
                return;
            }
            if (result.status() == 401) {
                // 授权失效：保留已加载规则与本地目录快照，仅提示
                HttpRouter.respondJson(exchange, 200, sourcesPayload(
                        sources.views(), "授权无效或已过期，仅显示本地已缓存列表"));
                return;
            }
            HttpRouter.respondJson(exchange, 502, ApiError.of("CATALOG_UNAVAILABLE",
                    "获取源列表失败 HTTP " + result.status()));
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                respondAfterInterruption(exchange, 200, sourcesPayload(
                        sources.views(), "无法连接授权服务器，仅显示本地已缓存列表"));
                return;
            }
            HttpRouter.respondJson(exchange, 200, sourcesPayload(
                    sources.views(), "无法连接授权服务器，仅显示本地已缓存列表"));
        }
    }

    // ===== POST .../enable | .../disable =====

    private void enable(HttpExchange exchange, Map<String, String> query) throws IOException {
        String sourceId = query.get("sourceId");
        if (sourceId == null || sourceId.isBlank()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "缺少 sourceId 路径参数"));
            return;
        }
        LicenseSettings current = settings.current();
        if (!current.hasApiKey()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("NO_API_KEY",
                    "未配置 API Key，无法加载官方源"));
            return;
        }
        try {
            sources.enable(sourceId.trim(), current.apiKey());
            HttpRouter.respondJson(exchange, 200, Map.of(
                    "ok", true,
                    "message", "已加载，规则将在引擎旁路重建后生效"));
        } catch (IllegalArgumentException e) {
            HttpRouter.respondJson(exchange, 404, ApiError.of("NOT_FOUND", e.getMessage()));
        } catch (IllegalStateException e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_STATE", e.getMessage()));
        } catch (IOException e) {
            HttpRouter.respondJson(exchange, 502, ApiError.of("DOWNLOAD_FAILED",
                    e.getMessage() == null ? "下载失败" : e.getMessage()));
        } catch (InterruptedException e) {
            respondAfterInterruption(exchange, 502, ApiError.of("DOWNLOAD_INTERRUPTED",
                    "下载被中断"));
        }
    }

    private void disable(HttpExchange exchange, Map<String, String> query) throws IOException {
        String sourceId = query.get("sourceId");
        if (sourceId == null || sourceId.isBlank()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "缺少 sourceId 路径参数"));
            return;
        }
        try {
            sources.disable(sourceId.trim());
            HttpRouter.respondJson(exchange, 200, Map.of(
                    "ok", true,
                    "message", "已卸载，规则立即失效（缓存保留）"));
        } catch (IllegalArgumentException e) {
            HttpRouter.respondJson(exchange, 404, ApiError.of("NOT_FOUND", e.getMessage()));
        }
    }

    // ===== 工具 =====

    /**
     * 授权状态响应体。未绑定 Key → 社区版；已绑定但 401 → valid=false。
     */
    private static Map<String, Object> statusPayload(LicenseSettings current,
                                                     LicenseInfo info, String error) {
        Map<String, Object> payload = new LinkedHashMap<>();
        boolean bound = current.hasApiKey();
        payload.put("bound", bound);
        payload.put("apiKeyMasked", current.maskedApiKey());
        // 社区版与授权版一致：唯一开关 telemetryEnabled，默认开启/二级默认关，均可一键关闭
        payload.put("telemetryEnabled", current.telemetryEnabled());
        payload.put("telemetryNoticeSeen", current.telemetryNoticeSeen());
        if (info == null) {
            payload.put("valid", !current.hasApiKey() ? true : error == null);
            payload.put("tier", "COMMUNITY");
            payload.put("tierName", "社区版");
            payload.put("username", "");
            payload.put("startAtMs", null);
            payload.put("expiresAtMs", null);
            payload.put("status", current.hasApiKey() ? "INVALID" : "ACTIVE");
        } else {
            payload.put("valid", true);
            payload.put("tier", info.tier());
            payload.put("tierName", tierName(info.tier()));
            payload.put("username", info.username());
            payload.put("startAtMs", info.startAtMs());
            payload.put("expiresAtMs", info.expiresAtMs());
            payload.put("status", info.status());
        }
        if (error != null) {
            payload.put("error", error);
        }
        return payload;
    }

    private static Map<String, Object> sourcesPayload(List<?> views, String message) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("sources", views);
        if (message != null) {
            payload.put("message", message);
        }
        return payload;
    }

    /**
     * 等保二级下遥测开关变更统一审计出口（仅合规开启且通道可用时记录，
     * 复用 {@link AuditLogService#record} 既有异步通道，不触碰主操作路径）。
     */
    private void audit(HttpExchange exchange, String action, String target, String details) {
        if (auditLog == null || !level2.getAsBoolean()) {
            return;
        }
        String clientIp = securityAudit != null
                ? securityAudit.clientIp(exchange)
                : SecurityAuditFilter.clientIpOf(exchange);
        auditLog.record(HttpRouter.operatorOf(exchange), clientIp, action, target,
                details == null ? "" : details);
    }

    /** 授权设置写盘失败：返回 500，内存保持旧值（不产生假成功）。 */
    private static void respondPersistFailure(HttpExchange exchange) throws IOException {
        HttpRouter.respondJson(exchange, 500, ApiError.of("PERSIST_FAILED",
                "授权设置写入失败，请检查数据目录写入权限"));
    }

    /**
     * 中断兜底响应：先清除线程中断标志再写响应（中断状态下 Socket 写入会提前失败，
     * 客户端读到的是连接重置而非错误码），写完后恢复标志，保证调用方仍能感知中断。
     */
    private static void respondAfterInterruption(HttpExchange exchange, int status, Object body)
            throws IOException {
        boolean interrupted = Thread.interrupted();
        try {
            HttpRouter.respondJson(exchange, status, body);
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static String tierName(String tier) {
        return switch (tier == null ? "" : tier) {
            case "FREE" -> "授权免费版";
            case "PRO" -> "专业版";
            case "PREMIUM" -> "高级版";
            default -> "未知版本";
        };
    }

    private static JsonNode readJson(HttpExchange exchange) throws IOException {
        try (InputStream in = exchange.getRequestBody()) {
            byte[] bytes = in.readNBytes(MAX_BODY_BYTES + 1);
            if (bytes.length > MAX_BODY_BYTES || bytes.length == 0) {
                return null;
            }
            return JsonSupport.MAPPER.readTree(bytes);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            return null;
        }
    }
}