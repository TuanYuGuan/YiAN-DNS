package com.example.dns.web.controller;

import com.example.dns.web.RuleService;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.RuleRequest;
import com.example.dns.web.dto.RuleResponse;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpExchange;

import java.util.Map;

/**
 * 规则控制器：POST /api/rules——解析并持久化动态规则，触发引擎重建钩子。
 */
public final class RuleController {

    private final RuleService ruleService;

    public RuleController(RuleService ruleService) {
        this.ruleService = ruleService;
    }

    public void register(HttpRouter router) {
        router.post("/api/rules", this::addRule);
    }

    private void addRule(HttpExchange exchange, Map<String, String> query) throws Exception {
        RuleRequest request = JsonSupport.read(exchange.getRequestBody(), RuleRequest.class);
        if (request == null || request.content() == null || request.content().isBlank()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST", "请求体缺少 content 字段"));
            return;
        }
        try {
            RuleResponse response = ruleService.add(request.content(), request.normalizedGroup());
            HttpRouter.respondJson(exchange, response.accepted() ? 200 : 400, response);
        } catch (IllegalStateException e) {
            HttpRouter.respondJson(exchange, 500, ApiError.of("RULE_PERSIST_FAILED", e.getMessage()));
        }
    }
}