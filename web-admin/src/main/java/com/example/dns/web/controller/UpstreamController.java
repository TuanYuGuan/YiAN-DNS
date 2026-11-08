package com.example.dns.web.controller;

import com.example.dns.web.UpstreamStateResetter;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.UpstreamResetResponse;
import com.example.dns.web.http.HttpRouter;
import com.sun.net.httpserver.HttpExchange;

import java.util.Map;

/**
 * 上游状态管理：POST /api/upstream/reset 一键清零全部上游的熔断计数与 RTT 积分
 * （配置本身不变，仅清运行期状态）。
 */
public final class UpstreamController {

    private final UpstreamStateResetter resetter;

    /**
     * @param resetter 由网关注入的重置动作；为 null 时接口返回 503
     */
    public UpstreamController(UpstreamStateResetter resetter) {
        this.resetter = resetter;
    }

    public void register(HttpRouter router) {
        router.post("/api/upstream/reset", this::reset);
    }

    private void reset(HttpExchange exchange, Map<String, String> query) throws Exception {
        if (resetter == null) {
            HttpRouter.respondJson(exchange, 503,
                    ApiError.of("UNAVAILABLE", "上游状态重置不可用：未装配重置动作"));
            return;
        }
        String message = resetter.reset();
        HttpRouter.respondJson(exchange, 200, new UpstreamResetResponse(true, message));
    }
}