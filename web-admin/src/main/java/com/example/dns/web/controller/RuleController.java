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

    public RuleController(RuleService ruleService) {
        this.ruleService = ruleService;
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
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "请求体缺少 content 字段"));
            return;
        }
        RuleResponse response = ruleService.add(request.content(), request.normalizedGroup());
        HttpRouter.respondJson(exchange, response.accepted() ? 200 : 400, response);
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
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "请求体缺少 content 字段"));
            return;
        }
        RuleResponse response = ruleService.replace(request.content(), request.normalizedGroup());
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
            HttpRouter.respondJson(exchange, 200, ruleService.addSource(request.name(),
                    request.url(), request.group(), request.normalizedIntervalSeconds(),
                    request.normalizedEnabled()));
        } catch (IllegalArgumentException e) {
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
            HttpRouter.respondJson(exchange, 200, new RuleSourceListResponse(sources));
        } catch (IllegalArgumentException e) {
            HttpRouter.respondJson(exchange, 400,
                    ApiError.of("INVALID_SOURCE", e.getMessage()));
        }
    }

    private void removeSource(HttpExchange exchange, Map<String, String> query) throws Exception {
        String id = query.get("id");
        if (id == null || id.isBlank()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST",
                    "缺少远程规则源 id"));
            return;
        }
        if (!ruleService.removeSource(id)) {
            HttpRouter.respondJson(exchange, 404, ApiError.of("NOT_FOUND",
                    "远程规则源不存在: " + id));
            return;
        }
        HttpRouter.respondJson(exchange, 200, Map.of("removed", true, "id", id));
    }

    private void refreshSources(HttpExchange exchange, Map<String, String> query) throws Exception {
        String id = query.get("id");
        String group = query.get("group");
        int refreshed;
        if (id != null && !id.isBlank()) {
            refreshed = ruleService.refreshSource(id);
        } else if (group != null && !group.isBlank()) {
            refreshed = ruleService.refreshGroup(group);
        } else {
            refreshed = ruleService.refreshSource(null);
        }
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
        Map<String, Object> body;
        try {
            body = JsonSupport.readMap(exchange.getRequestBody());
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON 对象"));
            return;
        }
        Object raw = body == null ? null : body.get("domain");
        if (raw == null || String.valueOf(raw).isBlank()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST", "请求体缺少 domain 字段"));
            return;
        }
        RuleResponse response = ruleService.add(String.valueOf(raw).trim(), group);
        HttpRouter.respondJson(exchange, response.accepted() ? 200 : 400, response);
    }
}