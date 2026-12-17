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

import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.storage.AuditLogService;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.auth.Resource;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 维护控制器（六张 SQLite 日志/统计表的用户清理入口全覆盖）：
 * <ul>
 *   <li>POST /api/maintenance/clear-query-log ——「清除保存数据」：清空查询日志内存缓冲、
 *       删除 SQLite {@code query_logs} 表，并联动清空综合日志四表
 *       {@code error_logs} / {@code runtime_logs} / {@code slow_logs} / {@code ai_dga_logs}
 *       （含各自待落盘队列）——综合日志页面全部 Tab 与「保存数据」语义对齐；
 *       合规关闭时同时清 {@code audit_logs}；合规开启时审计日志由
 *       {@code AuditLogService} 保护，普通清空入口不会删除审计记录（须走独立高危端点）；</li>
 *   <li>POST /api/maintenance/clear-stats ——「清除统计数据」：清零查询统计（小时桶/累计/排行）、
 *       指标计数器与首页性能指标（QPS/峰值/分位/失败/小时折线/实时序列/lifetime 累计），
 *       并同步清空 SQLite {@code statistics} 表——否则重启 seed 会把已清除的累计值"复活"。</li>
 * </ul>
 * 两类操作均记入操作日志（可选注入；执行清理的动作本身会留痕一条记录）。
 */
public final class MaintenanceController {

    private final QueryLogService queryLog;
    private final MetricsRegistry metrics;
    private final PerformanceMetrics performanceMetrics;
    private final SqlitePersistenceService sqliteStorage;
    private final AuthService auth;
    private final AuditLogService auditLog;

    public MaintenanceController(QueryLogService queryLog, MetricsRegistry metrics,
                                 PerformanceMetrics performanceMetrics) {
        this(queryLog, metrics, performanceMetrics, null, null, null);
    }

    /**
     * 带持久化/审计注入的构造器。
     *
     * @param queryLog           查询日志服务（内存缓冲+store 清空入口）
     * @param metrics            指标注册表
     * @param performanceMetrics 首页性能指标
     * @param sqliteStorage      SQLite 持久化服务，可为 null（未启用时统计清零仅内存）
     * @param auth               认证服务（解析操作用户），可为 null
     * @param auditLog           操作日志服务，可为 null
     */
    public MaintenanceController(QueryLogService queryLog, MetricsRegistry metrics,
                                 PerformanceMetrics performanceMetrics,
                                 SqlitePersistenceService sqliteStorage,
                                 AuthService auth, AuditLogService auditLog) {
        this.queryLog = queryLog;
        this.metrics = metrics;
        this.performanceMetrics = performanceMetrics;
        this.sqliteStorage = sqliteStorage;
        this.auth = auth;
        this.auditLog = auditLog;
    }

    public void register(HttpRouter router) {
        router.res("POST", "/api/maintenance/clear-query-log", Resource.MAINTENANCE, this::clearQueryLog);
        router.res("POST", "/api/maintenance/clear-stats", Resource.MAINTENANCE, this::clearStats);
    }

    private void clearQueryLog(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (queryLog == null && sqliteStorage == null) {
            HttpRouter.respondJson(exchange, 409, error("查询日志未启用"));
            return;
        }
        try {
            if (queryLog != null) {
                queryLog.clearEntries();
            }
            // 「清除保存数据」覆盖全部日志表：解析日志 query_logs + 操作日志 audit_logs
            // + 综合日志四表 error/runtime/slow/ai_dga（含各自待落盘队列）
            if (sqliteStorage != null) {
                sqliteStorage.clearAuditLogs();
                sqliteStorage.clearUnifiedLogs();
            }
        } catch (Exception e) {
            // 500 脱敏（信息泄露红线）：SQLite IO 异常消息可能含 dataDir 绝对路径，堆栈只写本地日志
            System.err.println("[ERROR] 清除保存数据失败: " + e);
            e.printStackTrace(System.err);
            HttpRouter.respondJson(exchange, 500,
                    error("清除保存数据失败(" + e.getClass().getSimpleName() + ")"));
            return;
        }
        record(exchange, "CLEAR_QUERY_LOG");
        HttpRouter.respondJson(exchange, 200, result("query-log"));
    }

    private void clearStats(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (queryLog != null) {
            queryLog.clearStatistics();
        }
        if (metrics instanceof InMemoryMetricsRegistry inMemory) {
            inMemory.clear();
        }
        if (performanceMetrics != null) {
            performanceMetrics.clear();
        }
        if (sqliteStorage != null) {
            try {
                sqliteStorage.clearStatistics();
            } catch (Exception e) {
                // 500 脱敏（信息泄露红线）：同上，异常消息可能含 dataDir 绝对路径
                System.err.println("[ERROR] 清除统计持久化数据失败: " + e);
                e.printStackTrace(System.err);
                HttpRouter.respondJson(exchange, 500,
                        error("清除统计持久化数据失败(" + e.getClass().getSimpleName() + ")"));
                return;
            }
        }
        record(exchange, "CLEAR_STATS");
        HttpRouter.respondJson(exchange, 200, result("stats"));
    }

    /** 记一条操作日志（未注入审计时静默）。 */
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
        auditLog.record(username, remoteIp(exchange), action, "maintenance", "");
    }

    /** 管理面客户端 IP。 */
    private static String remoteIp(HttpExchange exchange) {
        return exchange.getRemoteAddress() == null
                ? "" : exchange.getRemoteAddress().getAddress().getHostAddress();
    }

    private static Map<String, Object> result(String target) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        body.put("target", target);
        body.put("message", "已清除");
        return body;
    }

    private static Map<String, Object> error(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", false);
        body.put("message", message);
        return body;
    }
}