package com.example.dns.web.controller;

import com.example.dns.config.ConfigPersistenceException;
import com.example.dns.config.ConfigValidationException;
import com.example.dns.config.DnsConfigManager;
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
 */
public final class ConfigController {

    private final DnsConfigManager configManager;

    public ConfigController(DnsConfigManager configManager) {
        this.configManager = configManager;
    }

    public void register(HttpRouter router) {
        router.get("/api/config", this::current);
        router.put("/api/config", this::update);
    }

    private void current(HttpExchange exchange, Map<String, String> query) throws Exception {
        HttpRouter.respondJson(exchange, 200, configManager.current().toTree());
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
        try {
            configManager.updateOverlay(patch);
            HttpRouter.respondJson(exchange, 200, ConfigUpdateResponse.ok(configManager.current().toTree()));
        } catch (ConfigValidationException e) {
            HttpRouter.respondJson(exchange, 400,
                    ConfigUpdateResponse.failed(ValidationError.fromConfigErrors(e.errors())));
        } catch (ConfigPersistenceException e) {
            HttpRouter.respondJson(exchange, 500, ApiError.of("PERSIST_FAILED", e.getMessage()));
        }
    }
}