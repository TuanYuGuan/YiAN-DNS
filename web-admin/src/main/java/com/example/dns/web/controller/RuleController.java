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

import com.example.dns.web.RuleService;
import com.example.dns.web.auth.Resource;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.RuleGroupSourcesRequest;
import com.example.dns.web.dto.RuleListResponse;
import com.example.dns.web.dto.RuleRefreshResponse;
import com.example.dns.web.dto.RuleRequest;
import com.example.dns.web.dto.RuleResponse;
import com.example.dns.web.dto.RuleSourceDto;
import com.example.dns.web.dto.RuleSourceListResponse;
import com.example.dns.web.dto.RuleSourceRequest;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpExchange;

import java.util.List;
import java.util.Map;

/**
 * 规则 API：
 * <ul>
 *   <li>POST /api/rules：追加规则文本（blocklist / allowlist / rewrite）；</li>
 *   <li>PUT  /api/rules：用文本整体替换某个组；</li>
 *   <li>GET/POST /api/rules/sources：查看/添加 HTTP(S) 远程规则源；</li>
 *   <li>DELETE /api/rules/sources?id=...：删除远程源；</li>
 *   <li>POST /api/rules/sources/refresh[?id=...]：立即刷新一个或全部远程源；</li>
 *   <li>POST /api/v1/rules/whitelist：查询日志快捷放行（请求体 {@code {"domain":"…"}}，
 *       复用 {@link RuleService#add} 追加 allowlist 组并触发引擎热重载）；</li>
 *   <li>POST /api/v1/rules/blocklist：查询日志快捷拦截（请求体 {@code {"domain":"…"}}，
 *       复用 {@link RuleService#add} 追加 blocklist 组并触发引擎热重载）。</li>
 * </ul>
 * 规则写入只更新内存快照并触发异步引擎重建，不阻塞 DNS 查询。
 */
public final class RuleController {

    private final RuleService ruleService;
    /** P1-8：操作审计通道（可为 null：未启用持久化/旧装配 → 不新增埋点）。 */
    private final com.example.dns.storage.AuditLogService auditLog;
    /** P1-8：安全事件过滤器（可为 null）——clientIp 复用 H5 逐跳剥离口径，不新写解析。 */
    private final com.example.dns.web.auth.SecurityAuditFilter securityAudit;
    /** P1-8：等保开关（null 视为关闭 → 新埋点完全不记，历史逐字节回归）。 */
    private final java.util.function.BooleanSupplier level2;

    /** 旧构造（无审计）：行为与历史版本逐字节一致，测试直建兼容。 */
    public RuleController(RuleService ruleService) {
        this(ruleService, null, null, null);
    }

    /**
     * 生产装配构造（P1-8 写操作审计）。
     *
     * @param auditLog     审计 VIP 通道（非阻塞 offer，复用既有哈希链，不建平行体系）
     * @param securityAudit 安全过滤器（提供 H5 真实客户端 IP；可为 null → 远端地址）
     * @param level2       合规开关供应器（null/关闭 → 全部新埋点静默）
     */
    public RuleController(RuleService ruleService,
                          com.example.dns.storage.AuditLogService auditLog,
                          com.example.dns.web.auth.SecurityAuditFilter securityAudit,
                          java.util.function.BooleanSupplier level2) {
        this.ruleService = ruleService;
        this.auditLog = auditLog;
        this.securityAudit = securityAudit;
        this.level2 = level2 == null ? () -> false : level2;
    }

    /**
     * P1-8：规则写操作统一审计出口——仅合规开启且通道可用时记录，经
     * {@code AuditLogService.record} 既有异步通道（非阻塞，不触碰主操作路径）。
     * 操作者取会话（{@link HttpRouter#operatorOf}），IP 取 H5 解析口径；
     * 403（RBAC）在拦截器层已由 H8 留痕，本方法只在 handler 内触发、结构上不双记。
     */
    private void audit(HttpExchange exchange, String action, String target, String details) {
        if (auditLog == null || !level2.getAsBoolean()) {
            return;
        }
        String clientIp = securityAudit != null
                ? securityAudit.clientIp(exchange)
                : com.example.dns.web.auth.SecurityAuditFilter.clientIpOf(exchange);
        auditLog.record(HttpRouter.operatorOf(exchange), clientIp, action, target,
                details == null ? "" : details);
    }

    /**
     * P1-8 脱敏：远程源 URL 仅保留 scheme://host/path（剥离 query 与 fragment——
     * 订阅地址 query 常携带 token/key 类凭据，对齐 H2 PSK 脱敏先例，绝不入审计）。
     */
    public static String maskUrl(String rawUrl) {
        if (rawUrl == null) {
            return "";
        }
        String url = rawUrl.trim();
        int cut = url.length();
        int query = url.indexOf('?');
        int fragment = url.indexOf('#');
        if (query >= 0) {
            cut = query;
        }
        if (fragment >= 0 && fragment < cut) {
            cut = fragment;
        }
        return url.substring(0, cut);
    }

    /** 单条源摘要（掩码 URL 前截断，防审计行膨胀）。 */
    private static String describeSource(RuleSourceDto source) {
        return "id=" + source.id() + ", name=" + source.name()
                + ", url=" + maskUrl(source.url());
    }

    /** 组内规则数概览（RuleResponse 自带变更后计数=after 侧摘要）。 */
    private static String countsOf(RuleResponse response) {
        return ", counts(block/allow/rewrite)=" + response.blockRuleCount()
                + "/" + response.allowRuleCount() + "/" + response.rewriteRuleCount();
    }

    public void register(HttpRouter router) {
        router.res("POST", "/api/rules", Resource.RULES, this::addRule);
        router.res("GET", "/api/rules", Resource.RULES, this::getRules);
        router.res("PUT", "/api/rules", Resource.RULES, this::replaceRule);
        router.res("GET", "/api/rules/sources", Resource.RULES, this::listSources);
        router.res("POST", "/api/rules/sources", Resource.RULES, this::addSource);
        router.res("PUT", "/api/rules/sources", Resource.RULES, this::saveGroupSources);
        router.res("DELETE", "/api/rules/sources", Resource.RULES, this::removeSource);
        router.res("POST", "/api/rules/sources/refresh", Resource.RULES, this::refreshSources);
        router.res("POST", "/api/v1/rules/whitelist", Resource.RULES, this::quickWhitelist);
        router.res("POST", "/api/v1/rules/blocklist", Resource.RULES, this::quickBlocklist);
    }

    private void addRule(HttpExchange exchange, Map<String, String> query) throws Exception {
        RuleRequest request = JsonSupport.read(exchange.getRequestBody(), RuleRequest.class);
        if (request == null || request.content() == null || request.content().isBlank()) {
            auditRuleRejected(exchange, "append", "BAD_REQUEST: content missing");
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "请求体缺少 content 字段"));
            return;
        }
        RuleResponse response = ruleService.add(request.content(), request.normalizedGroup());
        auditRuleResult(exchange, "append", request.normalizedGroup(),
            lineCount(request.content()), response);
        HttpRouter.respondJson(exchange, response.accepted() ? 200 : 400, response);
    }

    /** 文本规则行数摘要（before 侧体量，绝不记录规则内容全文——防审计膨胀与敏感外泄）。 */
    private static int lineCount(String content) {
        return content == null || content.isBlank()
                ? 0 : content.trim().split("\\R").length;
    }

    private void auditRuleResult(HttpExchange exchange, String mode, String group,
                                 int lines, RuleResponse response) {
        if (response.accepted()) {
            audit(exchange, "RULE_UPDATE", String.valueOf(response.group()),
                    "Mode: " + mode + ", Lines: " + lines + ", Added: "
                            + response.addedRules() + countsOf(response)
                            + ", Msg: " + response.message());
        } else {
            audit(exchange, "RULE_REJECTED", String.valueOf(response.group()),
                    "Mode: " + mode + ", Lines: " + lines + ", Reason: "
                            + response.message());
        }
    }

    private void auditRuleRejected(HttpExchange exchange, String mode, String reason) {
        audit(exchange, "RULE_REJECTED", "-", "Mode: " + mode + ", Reason: " + reason);
    }

    private void getRules(HttpExchange exchange, Map<String, String> query) throws Exception {
        String group = query.getOrDefault("group", RuleService.GROUP_BLOCKLIST);
        String normalized = group == null ? RuleService.GROUP_BLOCKLIST
                : group.trim().toLowerCase();
        List<RuleSourceDto> sources = RuleService.GROUP_CUSTOM.equals(normalized)
                ? List.of() : ruleService.sourcesForGroup(normalized);
        HttpRouter.respondJson(exchange, 200, new RuleListResponse(normalized,
                ruleService.localText(normalized),
                ruleService.localRuleCount(RuleService.GROUP_BLOCKLIST),
                ruleService.localRuleCount(RuleService.GROUP_ALLOWLIST),
                ruleService.localRuleCount(RuleService.GROUP_REWRITE),
                ruleService.localRuleCount(RuleService.GROUP_CUSTOM),
                sources));
    }

    private void replaceRule(HttpExchange exchange, Map<String, String> query) throws Exception {
        RuleRequest request = JsonSupport.read(exchange.getRequestBody(), RuleRequest.class);
        if (request == null || request.content() == null) {
            auditRuleRejected(exchange, "replace", "BAD_REQUEST: content missing");
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "请求体缺少 content 字段"));
            return;
        }
        RuleResponse response = ruleService.replace(request.content(), request.normalizedGroup());
        auditRuleResult(exchange, "replace", request.normalizedGroup(),
            lineCount(request.content()), response);
        HttpRouter.respondJson(exchange, response.accepted() ? 200 : 400, response);
    }

    private void listSources(HttpExchange exchange, Map<String, String> query) throws Exception {
        HttpRouter.respondJson(exchange, 200,
                new RuleSourceListResponse(ruleService.sources()));
    }

    private void addSource(HttpExchange exchange, Map<String, String> query) throws Exception {
        RuleSourceRequest request = JsonSupport.read(exchange.getRequestBody(),
                RuleSourceRequest.class);
        if (request == null || request.url() == null || request.url().isBlank()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "请求体缺少 url 字段"));
            return;
        }
        try {
            RuleSourceDto created = ruleService.addSource(request.name(),
                    request.url(), request.group(), request.normalizedIntervalSeconds(),
                    request.normalizedEnabled());
            // P1-8：目标资源以 name/masked url 标识——url 的 query 段剥离（订阅地址
            // 常携 token/key 凭据，对齐 H2 脱敏先例，绝不入审计）
            audit(exchange, "RULE_SOURCE_UPDATE", String.valueOf(created.group()),
                    "Action: add, " + describeSource(created) + ", interval="
                            + created.intervalSeconds() + "s, enabled=" + created.enabled());
            HttpRouter.respondJson(exchange, 200, created);
        } catch (IllegalArgumentException e) {
            audit(exchange, "RULE_SOURCE_REJECTED",
                    String.valueOf(request.group()), "Action: add, Name: "
                            + request.name() + ", Reason: " + e.getMessage());
            HttpRouter.respondJson(exchange, 400,
                    ApiError.of("INVALID_SOURCE", e.getMessage()));
        }
    }

    private void saveGroupSources(HttpExchange exchange, Map<String, String> query)
            throws Exception {
        RuleGroupSourcesRequest request = JsonSupport.read(exchange.getRequestBody(),
                RuleGroupSourcesRequest.class);
        if (request == null || request.group() == null || request.group().isBlank()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "请求体缺少 group 字段"));
            return;
        }
        try {
            List<RuleSourceDto> sources = ruleService.saveSourceItems(request.group(),
                    request.normalizedSources(), request.normalizedIntervalSeconds(),
                    request.normalizedEnabled());
            audit(exchange, "RULE_SOURCE_UPDATE", String.valueOf(request.group()),
                    "Action: save, Count: " + sources.size() + ", Sources: "
                            + summarizeSources(sources));
            HttpRouter.respondJson(exchange, 200, new RuleSourceListResponse(sources));
        } catch (IllegalArgumentException e) {
            audit(exchange, "RULE_SOURCE_REJECTED", String.valueOf(request.group()),
                    "Action: save, Reason: " + e.getMessage());
            HttpRouter.respondJson(exchange, 400,
                    ApiError.of("INVALID_SOURCE", e.getMessage()));
        }
    }

    /** 掩码源清单摘要（最多列 3 条，其余计数折叠——防审计行膨胀，与单源摘要同脱敏口径）。 */
    private static String summarizeSources(List<RuleSourceDto> sources) {
        StringBuilder sb = new StringBuilder();
        int shown = Math.min(3, sources.size());
        for (int i = 0; i < shown; i++) {
            if (i > 0) {
                sb.append("; ");
            }
            sb.append(describeSource(sources.get(i)));
        }
        if (sources.size() > shown) {
            sb.append("; +").append(sources.size() - shown).append(" more");
        }
        return sb.length() == 0 ? "-" : sb.toString();
    }

    private void removeSource(HttpExchange exchange, Map<String, String> query) throws Exception {
        String id = query.get("id");
        if (id == null || id.isBlank()) {
            audit(exchange, "RULE_SOURCE_REJECTED", "-",
                    "Action: remove, Reason: BAD_REQUEST id missing");

            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "缺少远程规则源 id"));
            return;
        }
        // P1-8：删除前反查被移除源（name+masked url+group）作为「变更前值」留痕
        RuleSourceDto removedSnapshot = null;
        if (auditLog != null && level2.getAsBoolean()) {
            for (RuleSourceDto source : ruleService.sources()) {
                if (id.trim().equals(source.id())) {
                    removedSnapshot = source;
                    break;
                }
            }
        }
        if (!ruleService.removeSource(id)) {
            audit(exchange, "RULE_SOURCE_REJECTED", id.trim(),
                    "Action: remove, Reason: NOT_FOUND");
            HttpRouter.respondJson(exchange, 404, ApiError.of("NOT_FOUND",
                    "远程规则源不存在: " + id));
            return;
        }
        audit(exchange, "RULE_SOURCE_UPDATE",
                removedSnapshot == null ? "-" : String.valueOf(removedSnapshot.group()),
                "Action: remove, id=" + id.trim()
                        + (removedSnapshot == null
                        ? "" : ", before{name=" + removedSnapshot.name()
                        + ", url=" + maskUrl(removedSnapshot.url()) + "}"));
        HttpRouter.respondJson(exchange, 200, Map.of("removed", true, "id", id));
    }

    private void refreshSources(HttpExchange exchange, Map<String, String> query) throws Exception {
        String id = query.get("id");
        String group = query.get("group");
        int refreshed;
        String scope;
        if (id != null && !id.isBlank()) {
            refreshed = ruleService.refreshSource(id);
            scope = "id=" + id.trim();
        } else if (group != null && !group.isBlank()) {
            refreshed = ruleService.refreshGroup(group);
            scope = "group=" + group.trim();
        } else {
            refreshed = ruleService.refreshSource(null);
            scope = "all";
        }
        // 刷新不改内容仅触发拉取：记录作用域与触发数（低频运维动作，不判 rejected）
        audit(exchange, "RULE_SOURCE_UPDATE", scope,
                "Action: refresh, Scope: " + scope + ", Triggered: " + refreshed);
        HttpRouter.respondJson(exchange, 200, new RuleRefreshResponse(true, refreshed,
                refreshed == 0 ? "没有可刷新的远程规则源" : "已触发 " + refreshed + " 个规则源刷新"));
    }

    /**
     * 查询日志快捷放行（{@code POST /api/v1/rules/whitelist}）。
     *
     * <p>请求体 {@code {"domain":"cn.bing.com"}}；内部复用
     * {@link RuleService#add}（allowlist 组）：域名文本经 RuleParser 校验、
     * 去重后持久化到本地规则文件，并触发过滤引擎异步热重载，无需重启网关。</p>
     */
    private void quickWhitelist(HttpExchange exchange, Map<String, String> query) throws Exception {
        quickAddDomain(exchange, RuleService.GROUP_ALLOWLIST);
    }

    /**
     * 查询日志快捷拦截（{@code POST /api/v1/rules/blocklist}）。
     *
     * <p>请求体 {@code {"domain":"ads.example.com"}}；内部复用
     * {@link RuleService#add}（blocklist 组），语义与快捷放行对称。</p>
     */
    private void quickBlocklist(HttpExchange exchange, Map<String, String> query) throws Exception {
        quickAddDomain(exchange, RuleService.GROUP_BLOCKLIST);
    }

    /**
     * 快捷加规则共用实现：读 domain → {@link RuleService#add} → 透传 {@link RuleResponse}。
     * 域名非法/重复时 {@code accepted=false}，以 400 返回并携带原因；
     * {@code RuleService.add} 内部已做落盘与热重载触发，本方法不额外加锁。
     */
    private void quickAddDomain(HttpExchange exchange, String group) throws Exception {
        String mode = RuleService.GROUP_ALLOWLIST.equals(group)
                ? "quick-allow" : "quick-block";
        Map<String, Object> body;
        try {
            body = JsonSupport.readMap(exchange.getRequestBody());
        } catch (Exception e) {
            auditRuleRejected(exchange, mode, "BAD_JSON");
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON 对象"));
            return;
        }
        Object raw = body == null ? null : body.get("domain");
        if (raw == null || String.valueOf(raw).isBlank()) {
            auditRuleRejected(exchange, mode, "BAD_REQUEST: domain missing");
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST", "请求体缺少 domain 字段"));
            return;
        }
        String domain = String.valueOf(raw).trim();
        RuleResponse response = ruleService.add(domain, group);
        // 快捷操作：域名本身即目标资源标识（非敏感），完整记录便于放行/拦截取证链
        if (response.accepted()) {
            audit(exchange, "RULE_UPDATE", String.valueOf(response.group()),
                    "Mode: " + mode + ", Domain: " + domain + ", Added: "
                            + response.addedRules() + countsOf(response)
                            + ", Msg: " + response.message());
        } else {
            audit(exchange, "RULE_REJECTED", String.valueOf(response.group()),
                    "Mode: " + mode + ", Domain: " + domain + ", Reason: "
                            + response.message());
        }
        HttpRouter.respondJson(exchange, response.accepted() ? 200 : 400, response);
    }
}