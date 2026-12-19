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

import com.example.dns.logging.QueryLogEntry;
import com.example.dns.storage.AiDgaLogRecord;
import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.AuditLogService;
import com.example.dns.storage.ErrorLogRecord;
import com.example.dns.storage.ErrorLogService;

import com.example.dns.storage.LogLevel;
import com.example.dns.storage.LogQuery;
import com.example.dns.storage.LogRuntimeSettings;
import com.example.dns.storage.QueryLogReason;
import com.example.dns.storage.RuntimeLogRecord;
import com.example.dns.storage.SlowLogRecord;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.storage.TopStatItem;
import com.example.dns.storage.UnifiedLogRow;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.auth.Resource;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.PageResult;
import com.example.dns.web.dto.QueryLogItemDto;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 综合日志查询 API（操作/错误/运行/慢日志）与运行时阈值设置。
 *
 * <ul>
 *   <li>{@code GET /api/v1/logs/{type}}：{@code type} 为 audit/error/runtime/slow，
 *       支持 {@code limit}、{@code offset}、{@code from}、{@code to}（epoch 毫秒）
 *       与 {@code keyword}，返回 {@code {items,total,limit,offset,type}}；</li>
 *       <li>{@code GET /api/v1/logs}（日志看板分页）：{@code type=query} 为解析日志流
 *       （早期「查询日志」页面数据，{@code query_logs} 表物理分页，status/reason
 *       推导列与 {@code /api/queries} 口径一致）；{@code type} 缺省或 {@code all} 时查
 *       error_logs+slow_logs 统一视图（有意不含 audit/runtime，规避四表 UNION 性能雷区）；{@code limit} 默认 50、
 *       <b>服务端硬上限 {@value #DASHBOARD_MAX_LIMIT}</b>（URL 强改 10000 也截断）；
 *       {@code offset} 默认 0；{@code keyword} 模糊过滤；{@code from}/{@code to}
 *       时间窗——{@code from} 缺省时强制取最近 {@value #DASHBOARD_DEFAULT_WINDOW_MS}
 *       毫秒，杜绝无条件全表 COUNT；{@code type=query} 额外支持 {@code status}
 *       （BLOCKED/PROCESSED/ERROR）与 {@code reason}（UPSTREAM/CACHE/FILTER/NXDOMAIN/
 *       UPSTREAM_ERROR/REFUSED/PARSE_ERROR/LOCAL）推导列过滤——非法值 400、
 *       仅 {@code type=query} 可用，SQL 谓词与展示层推导逻辑严格同构；
 *       返回 {@link PageResult}（{@code total/rows/limit/offset/type}）；</li>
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
    /** P1-9 导出边界：默认窗口 7 天 / 最大窗口 31 天 / 行数上限 5 万 / 每批 500（=LogQuery.MAX_LIMIT）。 */
    private static final long EXPORT_DEFAULT_WINDOW_MS = 7L * 24 * 3_600_000L;
    private static final long EXPORT_MAX_WINDOW_MS = 31L * 24 * 3_600_000L;
    private static final int EXPORT_MAX_ROWS = 50_000;
    private static final int EXPORT_BATCH = 500;
    private static final int REPORT_TOP_N = 10;
    /** P1-9 CSV 可读日期时间列（Excel 友好，秒级定长）。 */
    private static final java.time.format.DateTimeFormatter CSV_DATETIME =
            java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final String TYPE_ERROR = "error";
    private static final String TYPE_RUNTIME = "runtime";
    private static final String TYPE_SLOW = "slow";
    /** AI 疑似 DGA 威胁日志（观察模式）：{@code ai_dga_logs} 表物理分页。 */
    static final String TYPE_AI_DGA = "ai_dga";

    /** 看板 ALL 模式：{@code error_logs} + {@code slow_logs} 统一视图（不含 audit/runtime）。 */
    static final String TYPE_ALL = "all";
    /** 看板解析日志口径：{@code query_logs} 表物理分页（早期「查询日志」页面的数据流）。 */
    static final String TYPE_QUERY = "query";
    /** 看板每页硬上限：{@code limit=10000} 之类强改一律截断到该值，禁止超量返回拖死前端。 */
    static final int DASHBOARD_MAX_LIMIT = 100;
    /** 解析日志（type=query）支持的状态过滤键（与展示层推导列一致）。 */
    private static final Set<String> QUERY_STATUSES = Set.of("BLOCKED", "PROCESSED", "ERROR");
    /**
     * 看板缺省时间窗：未带 {@code from} 时强制按「最近 1 小时」统计，
     * COUNT 必须携带时间范围约束（百万行级无条件全表 COUNT 是明确禁止的雷区）。
     */
    static final long DASHBOARD_DEFAULT_WINDOW_MS = 3_600_000L;
    /** AI 疑似威胁 Top 排行图条数：需求固定 Top5。 */
    static final int TOP_STATS_LIMIT = 5;

    private final SqlitePersistenceService persistence;
    private final AuthService auth;
    /** 安全事件审计过滤器（可为 null：H7 高危清空参数非法拒绝不留痕）。 */
    private final com.example.dns.web.auth.SecurityAuditFilter securityAudit;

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
        this(persistence, auth, null);
    }

    /**
     * 注入安全审计过滤器（生产装配使用；H7 高危清空参数非法拒绝留痕）。
     *
     * @param securityAudit 安全事件审计过滤器（可为 null → 不留痕，响应不变）
     */
    public LogQueryController(SqlitePersistenceService persistence, AuthService auth,
                              com.example.dns.web.auth.SecurityAuditFilter securityAudit) {
        this.persistence = persistence;
        this.auth = auth;
        this.securityAudit = securityAudit;
    }

    public void register(HttpRouter router) {
        // 显式路由优先于模板：/api/v1/logs/settings 不会被 {type} 捕获
        router.get("/api/v1/logs", this::dashboard);
        // AI 疑似威胁 Top5 聚合（段数 5，与单段模板 /api/v1/logs/{type} 不冲突，精确路由优先）
        router.get("/api/v1/logs/ai_dga/top_stats", this::aiDgaTopStats);

        router.get("/api/v1/logs/settings", this::settings);
        // 日志设置写入归「配置管理」资源面；日志查看为纯只读展示（保持角色级只读）
        router.res("PUT", "/api/v1/logs/settings", Resource.CONFIG, this::updateSettings);
        // P0-5 审计防删改：链校验（只读）+ 高危清空。
        // B3 权限提升：清空从 MAINTENANCE 面收敛为 SUPER_ADMIN 专属路由
        // （不带 resource 面 → 不接受细粒度覆盖降权，ADMIN 默认 403）
        // H8：审计读取三端点（分页/链校验/对账）从 VIEWER 通道与 MAINTENANCE 面
        // 收敛到 AUDIT 专用面——精确路由优先于 template，type=audit 的 URL
        // 不再走 VIEWER；合规开时 VIEWER cap=NONE 彻底失去，合规关按普通面规则回归
        router.res("GET", "/api/v1/logs/audit", Resource.AUDIT, this::listAudit);
        router.res("GET", "/api/v1/logs/audit/verify", Resource.AUDIT, this::verifyAuditChain);
        router.res("GET", "/api/v1/logs/audit/reconcile", Resource.AUDIT,
                this::reconcileAuditTrail);
        // P1-9：审计导出（CSV 流式）与月度报告（JSON 聚合）——同挂 AUDIT 资源面，
        // 复用 H8 权限收敛（SUPER 放行 / ADMIN 须显式授予 / VIEWER 403+拦截器留痕）；
        // 精确路由四段路径，与两段 template /api/v1/logs/{type} 无冲突
        router.res("GET", "/api/v1/logs/audit/export", Resource.AUDIT, this::exportAuditCsv);
        router.res("GET", "/api/v1/logs/audit/report", Resource.AUDIT, this::auditMonthlyReport);
        router.superAdmin("POST", "/api/v1/logs/audit/clear", this::clearAuditLogs);
        router.template("GET", "/api/v1/logs/{type}", this::list);
    }

    /**
     * H8：审计日志分页读取（{@code GET /api/v1/logs/audit} 精确路由，挂 AUDIT 专用面）。
     * 类型由路径确定（template 的 {type} 注入不适用于精确路由），复用 {@link #list} 逻辑。
     */
    private void listAudit(HttpExchange exchange, Map<String, String> query) throws Exception {
        Map<String, String> merged = new LinkedHashMap<>(query);
        merged.put("type", TYPE_AUDIT);
        list(exchange, merged);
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
        if (!isSingleType(type)) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("UNKNOWN_LOG_TYPE",
                    "未知日志类型: " + query.get("type")
                            + "（仅支持 audit/error/runtime/slow/ai_dga）"));
            return;
        }
        LogQuery logQuery = new LogQuery(
                parseLong(query.get("from"), 0L),
                parseLong(query.get("to"), Long.MAX_VALUE),
                query.get("keyword"),
                parseLimit(query.get("limit")),
                parseOffset(query.get("offset")));
        List<Map<String, Object>> items = new ArrayList<>();
        long total;
        try {
            total = collectRows(type, logQuery, items);
        } catch (SQLException | IOException e) {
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

    /**
     * 日志看板统一分页查询（{@code GET /api/v1/logs}），返回 {@link PageResult}。
     *
     * <p>三个性能红线全部在服务端强制：
     * <ul>
     *   <li>{@code limit} 超过 {@value #DASHBOARD_MAX_LIMIT} 一律截断
     *       （URL 手改 {@code limit=10000} 也只会拿到 100 条），缺省 50；</li>
     *   <li>{@code from} 缺省强制「最近 {@value #DASHBOARD_DEFAULT_WINDOW_MS} 毫秒」窗口，
     *       COUNT(*) 必然带时间范围约束，杜绝无条件全表统计；</li>
     *   <li>{@code type} 缺省/{@code all} 只聚合 error_logs + slow_logs 统一视图，
     *       由 {@code UnifiedLogDao} 在 SQL 层 {@code LIMIT ? OFFSET ?} 物理分页，
     *       不做四表 UNION、不回内存截取。</li>
     * </ul>
     */
    private void dashboard(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("STORAGE_DISABLED",
                    "SQLite 持久化未启用，无可查询日志"));
            return;
        }
        String type = normalizeType(query.get("type"));
        if (type.isEmpty()) {
            type = TYPE_ALL;
        }
        if (!isDashboardType(type)) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("UNKNOWN_LOG_TYPE",
                    "未知日志类型: " + query.get("type")
                            + "（仅支持 query/all/audit/error/runtime/slow/ai_dga）"));
            return;
        }
        long now = System.currentTimeMillis();
        long from = parseLong(query.get("from"), 0L);
        if (from <= 0L) {
            from = now - DASHBOARD_DEFAULT_WINDOW_MS;
        }
        long to = parseLong(query.get("to"), now);
        if (to <= 0L) {
            to = now;
        }
        // 解析日志推导列过滤键（status/reason）：仅 type=query 支持，非法值显式 400
        String status = normalizeKey(query.get("status"));
        String reason = normalizeKey(query.get("reason"));
        if (!TYPE_QUERY.equals(type) && (!status.isEmpty() || !reason.isEmpty())) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_FILTER_SCOPE",
                    "status/reason 过滤仅支持 type=query（解析日志）"));
            return;
        }
        if (!status.isEmpty() && !QUERY_STATUSES.contains(status)) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_STATUS",
                    "未知状态过滤键: " + query.get("status") + "（仅支持 BLOCKED/PROCESSED/ERROR）"));
            return;
        }
        if (!reason.isEmpty() && QueryLogReason.parse(reason) == null) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_REASON",
                    "未知原因过滤键: " + query.get("reason")
                            + "（仅支持 UPSTREAM/CACHE/FILTER/NXDOMAIN/UPSTREAM_ERROR/REFUSED/PARSE_ERROR/LOCAL）"));
            return;
        }
        LogQuery logQuery = new LogQuery(from, to, query.get("keyword"),
                clampDashboardLimit(query.get("limit")), parseOffset(query.get("offset")),
                status, reason);
        List<Map<String, Object>> rows = new ArrayList<>();
        long total;
        try {
            total = collectRows(type, logQuery, rows);
        } catch (SQLException | IOException e) {
            HttpRouter.respondJson(exchange, 500, ApiError.of("LOG_QUERY_FAILED",
                    "看板日志查询失败: " + e.getMessage()));
            return;
        }
        HttpRouter.respondJson(exchange, 200, new PageResult<>(
                total, rows, logQuery.limit(), logQuery.offset(), type));
    }

    /**
     * AI 疑似威胁 Top5 聚合（{@code GET /api/v1/logs/ai_dga/top_stats}）。
     *
     * <p>供页面顶部双卡排行图消费：返回时间窗内 {@code topDomains}（被判定为 AI 疑似
     * 威胁的二级域名 Top5）与 {@code topIps}（客户端 IP Top5）。</p>
     *
     * <p><b>性能红线</b>：{@code from}/{@code to} 为 <b>强制必传</b>（缺失/非法直接 400），
     * 杜绝无条件全表聚合；域名侧在写入时已预计算二级域名列 {@code sld}，此处仅
     * {@code GROUP BY ... ORDER BY COUNT(*) DESC LIMIT 5} 物理聚合，不回内存排序。</p>
     */
    private void aiDgaTopStats(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("STORAGE_DISABLED",
                    "SQLite 持久化未启用，无可聚合日志"));
            return;
        }
        String rawFrom = query.get("from");
        String rawTo = query.get("to");
        if (rawFrom == null || rawFrom.isBlank() || rawTo == null || rawTo.isBlank()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("TIME_RANGE_REQUIRED",
                    "必须指定 from 与 to 时间范围（epoch 毫秒），禁止无时间限制的全表聚合"));
            return;
        }
        long from;
        long to;
        try {
            from = Long.parseLong(rawFrom.trim());
            to = Long.parseLong(rawTo.trim());
        } catch (NumberFormatException e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_TIME_RANGE",
                    "from/to 必须是整数毫秒时间戳"));
            return;
        }
        if (from < 0L || to <= 0L || from > to) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_TIME_RANGE",
                    "from/to 非法或时间倒挂（需 0 <= from <= to）"));
            return;
        }
        List<TopStatItem> topDomains;
        List<TopStatItem> topIps;
        try {
            // 只读「对象 × 分钟」物化桶做 SUM（时间积分），绝不扫 ai_dga_logs 明细
            topDomains = persistence.sldMinute().topDomains(from, to, TOP_STATS_LIMIT);
            topIps = persistence.sldMinute().topClientIps(from, to, TOP_STATS_LIMIT);
        } catch (SQLException e) {
            HttpRouter.respondJson(exchange, 500, ApiError.of("TOP_STATS_FAILED",
                    "Top5 聚合失败: " + e.getMessage()));
            return;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("from", from);
        body.put("to", to);
        body.put("topDomains", topDomains);
        body.put("topIps", topIps);
        HttpRouter.respondJson(exchange, 200, body);
    }

    /**
     * 按类型路由「当前页查询 + 独立 COUNT」，行写入 {@code out}、返回 total。
     * {@code all} 走统一视图 DAO；调用方必须先经
     * {@link #isSingleType}/{@link #isDashboardType} 校验，default 为防御性分支。
     */
    private long collectRows(String type, LogQuery logQuery,
                             List<Map<String, Object>> out) throws SQLException, IOException {
        return switch (type) {
            case TYPE_AUDIT -> {
                out.addAll(mapAudit(persistence.auditLog().query(logQuery)));
                yield persistence.auditLog().count(logQuery);
            }
            case TYPE_ERROR -> {
                out.addAll(mapError(persistence.errorLog().query(logQuery)));
                yield persistence.errorLog().count(logQuery);
            }
            case TYPE_RUNTIME -> {
                out.addAll(mapRuntime(persistence.runtimeLog().query(logQuery)));
                yield persistence.runtimeLog().count(logQuery);
            }
            case TYPE_SLOW -> {
                out.addAll(mapSlow(persistence.slowLog().query(logQuery)));
                yield persistence.slowLog().count(logQuery);
            }
            case TYPE_AI_DGA -> {
                out.addAll(mapAiDga(persistence.aiDgaLog().query(logQuery)));
                yield persistence.aiDgaLog().count(logQuery);
            }

            case TYPE_ALL -> {
                out.addAll(mapUnified(persistence.unifiedLog().query(logQuery)));
                yield persistence.unifiedLog().count(logQuery);
            }
            case TYPE_QUERY -> {
                // 解析日志自 v1.1.0-Beta3 起唯一通道为 SQLite；看板以落盘表为准，
                // WHERE 时间/keyword + LIMIT/OFFSET 物理分页，与综合日志同一红线口径
                List<QueryLogEntry> entries = persistence.queryLogStore().queryPage(logQuery);
                Map<String, Double> aiProbMap = aiDgaProbabilityMap(persistence, logQuery, entries);
                out.addAll(mapQueryLogs(entries, aiProbMap));
                yield persistence.queryLogStore().countPage(logQuery);
            }
            default -> throw new IllegalStateException("非法日志类型: " + type);
        };
    }

    /** 操作日志行映射（列名与 {@code audit_logs} 字段级口径一致）。 */
    private static List<Map<String, Object>> mapAudit(List<AuditLogRecord> records) {
        List<Map<String, Object>> items = new ArrayList<>();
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
        return items;
    }

    /** 错误日志行映射。 */
    private static List<Map<String, Object>> mapError(List<ErrorLogRecord> records) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (ErrorLogRecord record : records) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("timestamp", record.timestampEpochMs());
            item.put("level", record.level());
            item.put("exceptionClass", record.exceptionClass());
            item.put("message", record.message());
            items.add(item);
        }
        return items;
    }

    /** 运行日志行映射。 */
    private static List<Map<String, Object>> mapRuntime(List<RuntimeLogRecord> records) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (RuntimeLogRecord record : records) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("timestamp", record.timestampEpochMs());
            item.put("eventType", record.eventType());
            item.put("message", record.message());
            items.add(item);
        }
        return items;
    }

    /** 慢日志行映射（type 列为 DNS 查询类型）。 */
    private static List<Map<String, Object>> mapSlow(List<SlowLogRecord> records) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (SlowLogRecord record : records) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("timestamp", record.timestampEpochMs());
            item.put("clientIp", record.clientIp());
            item.put("domain", record.domain());
            item.put("type", record.queryType());
            item.put("elapsedMs", record.elapsedMs());
            items.add(item);
        }
        return items;
    }

    /** AI 疑似 DGA 威胁日志行映射（clientIp / domain / probability）。 */
    private static List<Map<String, Object>> mapAiDga(List<AiDgaLogRecord> records) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (AiDgaLogRecord record : records) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("timestamp", record.timestampEpochMs());
            item.put("clientIp", record.clientIp());
            item.put("domain", record.domain());
            item.put("probability", record.probability());
            items.add(item);
        }
        return items;
    }

    /** 统一视图行映射：logType 标来源（ERROR/SLOW），不属于该来源的列置空。 */
    private static List<Map<String, Object>> mapUnified(List<UnifiedLogRow> records) {        List<Map<String, Object>> items = new ArrayList<>();
        for (UnifiedLogRow record : records) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("logType", record.logType());
            item.put("timestamp", record.timestampEpochMs());
            item.put("level", record.level());
            item.put("exceptionClass", record.exceptionClass());
            item.put("message", record.message());
            item.put("clientIp", record.clientIp());
            item.put("domain", record.domain());
            item.put("queryType", record.queryType());
            item.put("elapsedMs", record.elapsedMs());
            items.add(item);
        }
        return items;
    }

    /**
     * 解析日志行映射：camelCase 字段与早期 {@link QueryLogItemDto} 展示口径完全一致，
     * status/reason 为展示层推导列（拦截/缓存命中/上游异常等），不入库。
     */
    private static List<Map<String, Object>> mapQueryLogs(List<QueryLogEntry> entries,
                                                           Map<String, Double> aiProbMap) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (QueryLogEntry entry : entries) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("timestamp", entry.timestampEpochMs());
            item.put("clientAddress", entry.clientAddress());
            item.put("qname", entry.qname());
            item.put("qtype", entry.qtype());
            item.put("protocol", entry.protocol());
            item.put("status", QueryLogItemDto.statusOf(entry));
            item.put("reason", QueryLogItemDto.reasonOf(entry));
            item.put("rcode", entry.rcode());
            item.put("blocked", entry.blocked());
            item.put("fromCache", entry.fromCache());
            item.put("upstream", entry.upstream());
            item.put("elapsedMs", entry.elapsedMs());
            item.put("answers", entry.answers());
            item.put("matchedRule", entry.matchedRule());
            item.put("causeType", entry.causeType());
            // AI 置信概率：仅 AI DGA 拦截行按归一化域名从 ai_dga_logs 回查（详情抽屉展示），其余 null
            Double probability = null;
            if (isAiDgaBlocked(entry)) {
                probability = aiProbMap.get(normalizeQname(entry.qname()));
            }
            item.put("probability", probability);
            items.add(item);
        }
        return items;
    }

    /**
     * AI 疑似威胁概率按域名映射：供查询日志详情抽屉回显 AI 引擎置信概率。
     * 真值仅存在于 {@code ai_dga_logs}（{@code query_logs} 无概率列），两侧键口径不同——
     * {@code query_logs.domain} 为原始 QNAME（dnsjava 绝对形态：保留大小写、带尾点），
     * {@code ai_dga_logs.domain} 为归一化值——必须先经 {@link #normalizeQname} 再匹配，
     * 否则恒 miss。仅取当前页 AI 拦截行的域名集合，同窗按域取最新一条
     * （{@code MAX(id) GROUP BY domain}），规避旧「全窗 LIMIT 截断」漏查；
     * 当前页无 AI 拦截行时零查询；查库失败不阻塞主列表（概率为辅助字段）。
     */
    private static Map<String, Double> aiDgaProbabilityMap(SqlitePersistenceService persistence,
                                                           LogQuery query,
                                                           List<QueryLogEntry> entries) {
        Set<String> domains = new LinkedHashSet<>();
        for (QueryLogEntry entry : entries) {
            if (isAiDgaBlocked(entry)) {
                domains.add(normalizeQname(entry.qname()));
            }
        }
        if (domains.isEmpty()) {
            return Map.of();
        }
        try {
            return persistence.aiDgaLog().latestProbabilityByDomains(
                    new ArrayList<>(domains), query.fromEpochMs(), query.toEpochMs());
        } catch (SQLException e) {
            System.err.println("[WARN] AI 概率映射构建失败: " + e.getMessage());
            return Map.of();
        }
    }

    /**

     * 是否 AI DGA 拦截行（与前端 {@code isAiDgaBlock} 同口径）：causeType 优先，
     * 兼容旧数据缺 cause_type 时的中文 matchedRule 文案。
     */
    private static boolean isAiDgaBlocked(QueryLogEntry entry) {
        return "AI_DGA_BLOCK".equals(entry.causeType())
                || "AI 拦截（疑似 DGA）".equals(entry.matchedRule());
    }

    /** QNAME 归一化：与 {@code DnsRequest.normalizedQname()} 严格同构（小写 + 去尾点）。 */
    private static String normalizeQname(String qname) {
        if (qname == null || qname.isEmpty()) {
            return "";
        }
        String n = qname.toLowerCase(Locale.ROOT);
        return n.endsWith(".") ? n.substring(0, n.length() - 1) : n;
    }

    /** {@code /{type}} 接口单表类型判定（不含 all）。 */
    private static boolean isSingleType(String type) {
        return TYPE_AUDIT.equals(type) || TYPE_ERROR.equals(type)
                || TYPE_RUNTIME.equals(type) || TYPE_SLOW.equals(type)
                || TYPE_AI_DGA.equals(type);
    }

    /** 看板类型判定：all、query（解析日志）或四表之一。 */
    private static boolean isDashboardType(String type) {
        return isSingleType(type) || TYPE_ALL.equals(type) || TYPE_QUERY.equals(type);
    }

    /**
     * 看板每页条数归一：缺省/非法/非正 → 50；超过 {@value #DASHBOARD_MAX_LIMIT}
     * → 强制截断（性能雷区 3：请求 limit=10000 只允许返回 100）。
     */
    private static int clampDashboardLimit(String raw) {
        int parsed = LogQuery.DEFAULT_LIMIT;
        if (raw != null && !raw.isBlank()) {
            try {
                parsed = Integer.parseInt(raw.trim());
            } catch (NumberFormatException e) {
                parsed = LogQuery.DEFAULT_LIMIT;
            }
        }
        if (parsed <= 0) {
            parsed = LogQuery.DEFAULT_LIMIT;
        }
        return Math.min(parsed, DASHBOARD_MAX_LIMIT);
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

    /**
     * GET /api/v1/logs/audit/verify：审计哈希链完整性校验。
     * 返回 {@code intact/checked/brokenRecordId/message}，断裂时 HTTP 仍为 200，
     * 由前端/运维按 intact=false 告警，避免只读探测被误判为接口故障。
     */
    private void verifyAuditChain(HttpExchange exchange, Map<String, String> query)
            throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("STORAGE_DISABLED",
                    "SQLite 持久化未启用，无法校验审计链"));
            return;
        }
        try {
            AuditLogService.ChainVerification result = persistence.auditLog().verifyChain();
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("intact", result.intact());
            body.put("checked", result.checked());
            body.put("brokenRecordId", result.brokenRecordId());
            body.put("message", result.message());
            HttpRouter.respondJson(exchange, 200, body);
        } catch (SQLException e) {
            System.err.println("[ERROR] 审计哈希链完整性校验失败: " + e);
            HttpRouter.respondJson(exchange, 500,
                    ApiError.of("AUDIT_VERIFY_FAILED", "审计哈希链校验失败("
                            + e.getClass().getSimpleName() + ")"));
        }
    }

    /**
     * GET /api/v1/logs/audit/reconcile（B6-3）：DB 链行与 append-only 留痕文件对账。
     * 防线：有 DB 写权限者重算整链+刷新锚点可骗过 verifyChain，但文件在 DB 之外
     * 独立留存，DB hash 序列与文件不一致即被发现。返回 HTTP 200 + ok 字段，
     * 由前端/运维按 ok=false 告警。
     */
    private void reconcileAuditTrail(HttpExchange exchange, Map<String, String> query)
            throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("STORAGE_DISABLED",
                    "SQLite 持久化未启用，无法执行审计对账"));
            return;
        }
        try {
            AuditLogService.TrailReconciliation result =
                    persistence.auditLog().reconcileTrail();
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("ok", result.ok());
            body.put("dbRows", result.dbRows());
            body.put("fileRows", result.fileRows());
            body.put("mismatchCount", result.mismatchCount());
            body.put("fileOnlyCount", result.fileOnlyCount());
            body.put("firstMismatchId", result.firstMismatchId());
            body.put("message", result.message());
            HttpRouter.respondJson(exchange, 200, body);
        } catch (SQLException | java.io.IOException e) {
            System.err.println("[ERROR] 审计 DB↔文件对账失败: " + e);
            HttpRouter.respondJson(exchange, 500,
                    ApiError.of("AUDIT_RECONCILE_FAILED", "审计对账失败("
                            + e.getClass().getSimpleName() + ")"));
        }
    }

    /**
     * POST /api/v1/logs/audit/clear：等保二级审计高危清空（合规关闭时拒绝）。
     * <p>B3 双人审批真实性：请求体必须携带 {@code approverToken}（审批人的独立
     * Bearer 会话或 API Token），服务端验证其解出的用户名等于 {@code approver}
     * 且不等于操作人——任意字符串/伪造 token/自审批一律拒绝；审批人凭证无法
     * 验证时（auth 缺失）fail-closed。{@code approvalTime} 由服务端生成，
     * 客户端传入值一律忽略。路由为 SUPER_ADMIN 专属（ADMIN 403）。</p>
     * 请求体：{@code {"confirm":true,"approver":"...","approverToken":"...","reason":"..."}}。
     */
    private void clearAuditLogs(HttpExchange exchange, Map<String, String> query)
            throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("STORAGE_DISABLED",
                    "SQLite 持久化未启用，无法清空审计日志"));
            return;
        }
        if (!persistence.auditLog().isComplianceEnabled()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("COMPLIANCE_DISABLED",
                    "合规未开启：审计日志无防删改模式，请使用原有「清除保存数据」入口"));
            return;
        }
        Map<String, Object> body;
        try {
            body = JsonSupport.readMap(exchange.getRequestBody());
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON 对象"));
            return;
        }
        // H7：走到此处已过 isComplianceEnabled 前置（合规必然开启）——参数非法拒绝
        // 统一经 rejectClear 留痕（POLICY_REJECTED → AuditLogService 哈希链）
        if (body == null || !Boolean.TRUE.equals(body.get("confirm"))) {
            rejectClear(exchange, "CONFIRM_REQUIRED",
                    "高危操作必须提交 confirm=true 进行二次确认");
            return;
        }
        String operator = currentUsername(exchange);
        String approver = textValue(body.get("approver"));
        if (approver.isEmpty()) {
            rejectClear(exchange, "APPROVER_REQUIRED", "必须提供审批人（双人审批）");
            return;
        }
        // B3：审批人标识长度与字符限制（仅可打印 ASCII，无空白/控制字符/分隔符）
        if (approver.length() > 64 || !approver.matches("[!-~]{1,64}")) {
            rejectClear(exchange, "APPROVER_INVALID",
                    "审批人仅允许 1-64 位可见 ASCII 字符（不含空格与控制字符）");
            return;
        }
        // B3：审批人必须真实认证——approverToken 解出的会话用户名须等于 approver
        String approverToken = textValue(body.get("approverToken"));
        if (approverToken.isEmpty()) {
            rejectClear(exchange, "APPROVER_UNVERIFIED",
                    "必须提供审批人的独立凭证 approverToken（会话或 API Token），"
                            + "不接受任意字符串冒充审批人");
            return;
        }
        AuthService.Session approverSession = auth == null ? null : auth.validate(approverToken);
        if (approverSession == null) {
            rejectClear(exchange, "APPROVER_UNVERIFIED",
                    "审批人凭证无效（不存在/已过期/已吊销），双人审批无法验证");
            return;
        }
        if (!approverSession.username().equalsIgnoreCase(approver)) {
            rejectClear(exchange, "APPROVER_MISMATCH",
                    "审批人字段与审批凭证所属用户不一致");
            return;
        }
        if (operator.equalsIgnoreCase(approverSession.username())) {
            rejectClear(exchange, "APPROVER_SELF",
                    "审批人不能与操作人相同（必须双人审批）");
            return;
        }
        // B3：reason 长度限制与控制字符剥离（换行/回车会破坏单行审计展示）
        String reason = textValue(body.get("reason")).replaceAll("[\\r\\n]", " ");
        if (reason.length() > 500) {
            reason = reason.substring(0, 500);
        }
        try {
            // approvalTime 不再信任客户端：服务端 clearWithAudit 内以 Instant.now() 生成
            AuditLogService.ClearResult result = persistence.clearAuditLogsWithApproval(
                    operator, remoteIp(exchange), approver, null, reason);
            Map<String, Object> bodyOut = new LinkedHashMap<>();
            bodyOut.put("ok", result.cleared());
            bodyOut.put("deleted", result.deleted());
            bodyOut.put("clearEventId", result.clearEventId());
            bodyOut.put("message", result.message());
            HttpRouter.respondJson(exchange, 200, bodyOut);
        } catch (IllegalArgumentException e) {
            rejectClear(exchange, "INVALID_APPROVAL", e.getMessage());
        } catch (SQLException e) {
            System.err.println("[ERROR] 审计高危清空失败: " + e);
            HttpRouter.respondJson(exchange, 500,
                    ApiError.of("AUDIT_CLEAR_FAILED", "审计清空失败("
                            + e.getClass().getSimpleName() + ")"));
        }
    }

    // ===================== P1-9 审计导出 CSV + 月度报告 =====================

    /**
     * GET /api/v1/logs/audit/export（P1-9）：审计 CSV 流式导出（AUDIT 资源面，H8 权限收敛）。
     * <p>边界：默认窗口 7 天 / 最大 31 天（超限 400 拒绝而非截断——截断的取证材料有
     * 误导性）；行数 ≤ maxRows（1..50000，默认 50000），到达即停写并回查 1 条精确判定
     * truncated；流式 chunked 写响应（每批 500=LogQuery.MAX_LIMIT），内存 O(批) 与总量无关。
     * UTF-8 BOM + RFC4180 转义 + 公式注入前缀防护（{@link #csvEscape}）。</p>
     * <p>快照语义：窗口上界在请求开始即固定，导出期间并发新写入（timestamp &gt; to）
     * 不进窗口，无分页偏移漂移。审计：{@code AUDIT_LOG_EXPORT}（finally 记录，
     * rows=已写出行数，中途断连亦有痕）。合规关闭 400 明确拒绝（P1-6 改名拒绝同口径）。</p>
     */
    private void exportAuditCsv(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("STORAGE_DISABLED",
                    "SQLite 持久化未启用，无可导出的审计日志"));
            return;
        }
        if (!persistence.auditLog().isComplianceEnabled()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("COMPLIANCE_DISABLED",
                    "合规未开启：不支持审计导出"));
            return;
        }
        long now = System.currentTimeMillis();
        long to = parseLong(query.get("to"), now);
        long from = parseLong(query.get("from"), now - EXPORT_DEFAULT_WINDOW_MS);
        if (from >= to) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("EXPORT_RANGE_INVALID",
                    "from 必须小于 to（epoch 毫秒）"));
            return;
        }
        if (to - from > EXPORT_MAX_WINDOW_MS) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("EXPORT_RANGE_TOO_LARGE",
                    "导出窗口最大 31 天，请缩小 from/to 范围"));
            return;
        }
        int maxRows = parseMaxRows(query.get("maxRows"));

        exchange.getResponseHeaders().set("Content-Type", "text/csv; charset=utf-8");
        // filename 仅由固定前缀与十进制数字构成——无头注入面
        exchange.getResponseHeaders().set("Content-Disposition",
                "attachment; filename=\"audit-export-" + from + "-" + to + ".csv\"");
        exchange.sendResponseHeaders(200, 0L);   // chunked 流式
        long rows = 0L;
        boolean truncated = false;
        try (java.io.Writer writer = new java.io.OutputStreamWriter(
                exchange.getResponseBody(), java.nio.charset.StandardCharsets.UTF_8)) {
            writer.write('\uFEFF');   // UTF-8 BOM：Excel 直接打开中文不乱码
            writer.write("timestamp,datetime,username,client_ip,action,target,details,"
                    + "prev_hash,hash\r\n");
            int offset = 0;
            while (rows < maxRows) {
                int batch = (int) Math.min(EXPORT_BATCH, maxRows - rows);
                List<AuditLogRecord> records = persistence.auditLog()
                        .query(new LogQuery(from, to, null, batch, offset));
                if (records.isEmpty()) {
                    break;
                }
                for (AuditLogRecord record : records) {
                    writer.write(csvEscape(String.valueOf(record.timestampEpochMs())));
                    writer.write(',');
                    writer.write(csvEscape(CSV_DATETIME.format(java.time.Instant
                            .ofEpochMilli(record.timestampEpochMs())
                            .atZone(java.time.ZoneId.systemDefault()).toLocalDateTime())));
                    writer.write(',');
                    writer.write(csvEscape(record.username()));
                    writer.write(',');
                    writer.write(csvEscape(record.clientIp()));
                    writer.write(',');
                    writer.write(csvEscape(record.action()));
                    writer.write(',');
                    writer.write(csvEscape(record.target()));
                    writer.write(',');
                    writer.write(csvEscape(record.details()));
                    writer.write(',');
                    writer.write(csvEscape(record.prevHash()));
                    writer.write(',');
                    writer.write(csvEscape(record.hash()));
                    writer.write("\r\n");
                    rows++;
                }
                offset += records.size();
                if (records.size() < batch) {
                    break;   // 末批
                }
            }
            if (rows >= maxRows) {
                // 精确判定：回查 1 条确认源内确有剩余（恰等于 maxRows 时不误报）
                truncated = !persistence.auditLog()
                        .query(new LogQuery(from, to, null, 1, offset)).isEmpty();
            }
            writer.flush();
        } finally {
            recordExportAudit(exchange, "Mode: csv-export, format=csv, from=" + from
                    + ", to=" + to + ", rows=" + rows + ", truncated=" + truncated);
        }
    }

    /**
     * GET /api/v1/logs/audit/report?month=YYYY-MM（P1-9）：月度审计报告（JSON）。
     * <p>统计维度：total、按 action 分布、操作者 TopN、client_ip TopN（N=10，
     * SQL 层 GROUP BY 范围聚合，列名白名单防注入）、哈希链校验结果（复用既有
     * {@code verifyChain()} 四字段形态）。month 缺省当月（系统时区），闭区间
     * [月初, 次月初)。审计：AUDIT_LOG_EXPORT（Mode: monthly-report）。</p>
     */
    private void auditMonthlyReport(HttpExchange exchange, Map<String, String> query)
            throws Exception {
        if (persistence == null) {
            HttpRouter.respondJson(exchange, 503, ApiError.of("STORAGE_DISABLED",
                    "SQLite 持久化未启用，无法生成审计月报"));
            return;
        }
        if (!persistence.auditLog().isComplianceEnabled()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("COMPLIANCE_DISABLED",
                    "合规未开启：不支持审计月度报告"));
            return;
        }
        String monthRaw = query.get("month");
        java.time.YearMonth month;
        try {
            month = monthRaw == null || monthRaw.isBlank()
                    ? java.time.YearMonth.now()
                    : java.time.YearMonth.parse(monthRaw.trim());
        } catch (java.time.DateTimeException e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("INVALID_MONTH",
                    "month 格式须为 YYYY-MM（如 2026-12）"));
            return;
        }
        java.time.ZoneId zone = java.time.ZoneId.systemDefault();
        long from = month.atDay(1).atStartOfDay(zone).toInstant().toEpochMilli();
        long to = month.plusMonths(1).atDay(1).atStartOfDay(zone).toInstant().toEpochMilli() - 1L;
        try {
            long total = persistence.auditLog().count(new LogQuery(from, to, null, 1, 0));
            Map<String, Long> byAction = persistence.auditLog().aggregateByAction(from, to);
            List<Map<String, Object>> topUsers = toPairs(
                    persistence.auditLog().topBy("username", from, to, REPORT_TOP_N), "username");
            List<Map<String, Object>> topClientIps = toPairs(
                    persistence.auditLog().topBy("client_ip", from, to, REPORT_TOP_N), "clientIp");
            AuditLogService.ChainVerification chain = persistence.auditLog().verifyChain();
            Map<String, Object> chainVerify = new LinkedHashMap<>();
            chainVerify.put("intact", chain.intact());
            chainVerify.put("checked", chain.checked());
            chainVerify.put("brokenRecordId", chain.brokenRecordId());
            chainVerify.put("message", chain.message());
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("month", month.toString());
            body.put("from", from);
            body.put("to", to);
            body.put("total", total);
            body.put("byAction", byAction);
            body.put("topUsers", topUsers);
            body.put("topClientIps", topClientIps);
            body.put("chainVerify", chainVerify);
            recordExportAudit(exchange, "Mode: monthly-report, month=" + month
                    + ", total=" + total + ", chainIntact=" + chain.intact());
            HttpRouter.respondJson(exchange, 200, body);
        } catch (SQLException e) {
            System.err.println("[ERROR] 审计月度报告生成失败: " + e);
            HttpRouter.respondJson(exchange, 500, ApiError.of("AUDIT_REPORT_FAILED",
                    "审计月度报告生成失败(" + e.getClass().getSimpleName() + ")"));
        }
    }

    private static List<Map<String, Object>> toPairs(
            List<com.example.dns.storage.AuditLogDao.AggregatedValue> values, String keyName) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (com.example.dns.storage.AuditLogDao.AggregatedValue value : values) {
            Map<String, Object> pair = new LinkedHashMap<>();
            pair.put(keyName, value.value());
            pair.put("count", value.count());
            out.add(pair);
        }
        return out;
    }

    /** maxRows 参数钳制（1..50000，缺省/非法取上限）。 */
    private static int parseMaxRows(String raw) {
        long parsed = parseLong(raw, EXPORT_MAX_ROWS);
        return (int) Math.max(1L, Math.min(EXPORT_MAX_ROWS, parsed));
    }

    /**
     * P1-9：导出/报告操作审计（{@code AUDIT_LOG_EXPORT}——与既有 {@code AUDIT_LOG_CLEAR}
     * 同族「对审计日志的操作」命名；CSV 与月报以 details 的 Mode 区分，P1-8
     * RULE_UPDATE 的 Mode 先例口径）。操作者=currentUsername；IP=remoteIp（H5 实例
     * 口径：可信代理逐跳剥离优先）。finally/异常场景不得掩盖主流程（响应已发出），
     * 失败仅告警——审计通道自身异常绝不向上抛。
     */
    private void recordExportAudit(HttpExchange exchange, String details) {
        try {
            persistence.auditLog().record(currentUsername(exchange), remoteIp(exchange),
                    "AUDIT_LOG_EXPORT", "audit", details);
        } catch (RuntimeException e) {
            System.err.println("[WARN] 审计导出事件记录失败: " + e.getClass().getSimpleName());
        }
    }

    /**
     * P1-9 CSV 字段防护（纯 JDK，包内可见供单测）：
     * ① <b>公式注入防护</b>——文本以 {@code = + - @ TAB CR} 开头加前缀 {@code '}
     * （OWASP 口径：Excel/WPS 不再按公式解析；导出各列均为文本列，时间戳列为纯数字
     * 串不受影响，details 若以 {@code -} 开头属可接受的显示级代价）；
     * ② <b>RFC4180 转义</b>——含 {@code , " CR LF} 时双引号包裹且内部引号加倍；
     * null → 空串。语义级脱敏在写入侧已达成（H2/P1-8），此处仅做格式级防护。
     */
    static String csvEscape(String value) {
        if (value == null) {
            return "";
        }
        String out = value;
        if (!out.isEmpty()) {
            char first = out.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@'
                    || first == '\t' || first == '\r') {
                out = "'" + out;
            }
        }
        if (out.indexOf(',') >= 0 || out.indexOf('"') >= 0
                || out.indexOf('\n') >= 0 || out.indexOf('\r') >= 0) {
            out = '"' + out.replace("\"", "\"\"") + '"';
        }
        return out;
    }

    /**
     * H7：审计高危清空的参数非法拒绝统一出口——POLICY_REJECTED 留痕 + 400 响应。
     * 仅在 {@code isComplianceEnabled=true} 前置之后的分支被调用（合规必然开启）；
     * {@code securityAudit} 为 null（旧装配/测试）时仅响应不留痕，行为与历史一致。
     */
    private void rejectClear(HttpExchange exchange, String code, String message)
            throws java.io.IOException {
        if (securityAudit != null) {
            securityAudit.onPolicyRejected(exchange, currentUsername(exchange), code, message);
        }
        HttpRouter.respondJson(exchange, 400, ApiError.of(code, message));
    }


    private static String textValue(Object value) {
        return value == null ? "" : String.valueOf(value).trim();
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

    /**
     * H5：管理面客户端 IP——经 {@link com.example.dns.web.auth.SecurityAuditFilter#clientIp}
     * 解析（合规开启且远端为可信代理时逐跳剥离 XFF）；未注入过滤器时直接取远端地址。
     * 合规关闭时不解析 XFF（历史行为）。
     */
    private String remoteIp(HttpExchange exchange) {
        if (securityAudit != null) {
            return securityAudit.clientIp(exchange);
        }
        return exchange.getRemoteAddress() == null || exchange.getRemoteAddress().getAddress() == null
                ? "" : exchange.getRemoteAddress().getAddress().getHostAddress();
    }

    private static String normalizeType(String raw) {
        return raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
    }

    /** 过滤键归一：null/空白 → 空串（不过滤），其余 trim + 大写（BLOCKED/UPSTREAM_ERROR 等枚举键口径）。 */
    private static String normalizeKey(String raw) {
        return raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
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