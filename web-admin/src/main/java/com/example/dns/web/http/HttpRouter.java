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

package com.example.dns.web.http;

import com.example.dns.web.auth.AuthService;
import com.example.dns.web.dto.ApiError;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * 轻量路由：方法+路径精确匹配，统一处理 Bearer 鉴权、CORS、JSON 错误封装与异常兜底。
 * 处理器在虚拟线程上执行（HttpServer executor 由装配方指定 Thread.ofVirtual）。
 * 另支持路径模板（形如 /a/{id}/b）：精确路由未命中时回退模板匹配，
 * 路径参数并入 query map（同名时覆盖 query 参数）。
 */
public final class HttpRouter {

    @FunctionalInterface
    public interface Handler {
        void handle(HttpExchange exchange, Map<String, String> query) throws Exception;
    }

    private record RouteKey(String method, String path) {
    }

    private record Route(boolean requiresAuth, Handler handler) {
    }

    private record TemplateRoute(String method, String[] segments, Route route) {
    }

    private record TemplateMatch(Route route, Map<String, String> pathParams) {
    }

    private final Map<RouteKey, Route> routes = new ConcurrentHashMap<>();
    private final List<TemplateRoute> templateRoutes = new CopyOnWriteArrayList<>();
    private final AuthService auth;
    private final boolean devCors;

    public HttpRouter(AuthService auth) {
        this(auth, true);
    }

    public HttpRouter(AuthService auth, boolean devCors) {
        this.auth = auth;
        this.devCors = devCors;
    }

    public HttpRouter get(String path, Handler handler) {
        return add("GET", path, true, handler);
    }

    public HttpRouter post(String path, Handler handler) {
        return add("POST", path, true, handler);
    }

    public HttpRouter put(String path, Handler handler) {
        return add("PUT", path, true, handler);
    }

    public HttpRouter anonymous(String method, String path, Handler handler) {
        return add(method, path, false, handler);
    }

    public HttpRouter add(String method, String path, boolean requiresAuth, Handler handler) {
        routes.put(new RouteKey(method, path), new Route(requiresAuth, handler));
        return this;
    }

    /**
     * 注册路径模板路由（如 {@code /api/v1/rules/sources/{sourceId}/refresh}）。
     * {@code {name}} 段捕获的值并入 handler 的 query map（覆盖同名 query 参数）。
     */
    public HttpRouter template(String method, String pattern, Handler handler) {
        String normalized = pattern.startsWith("/") ? pattern.substring(1) : pattern;
        templateRoutes.add(new TemplateRoute(method, normalized.split("/"),
                new Route(true, handler)));
        return this;
    }

    private TemplateMatch matchTemplate(String method, String path) {
        if (templateRoutes.isEmpty()) {
            return null;
        }
        String[] actual = path.startsWith("/") ? path.substring(1).split("/") : path.split("/");
        for (TemplateRoute candidate : templateRoutes) {
            if (!candidate.method().equals(method)
                    || candidate.segments().length != actual.length) {
                continue;
            }
            Map<String, String> params = new HashMap<>();
            boolean matched = true;
            for (int i = 0; i < actual.length; i++) {
                String segment = candidate.segments()[i];
                if (segment.length() > 2 && segment.charAt(0) == '{'
                        && segment.charAt(segment.length() - 1) == '}') {
                    if (actual[i].isEmpty()) {
                        matched = false;
                        break;
                    }
                    params.put(segment.substring(1, segment.length() - 1), actual[i]);
                } else if (!segment.equals(actual[i])) {
                    matched = false;
                    break;
                }
            }
            if (matched) {
                return new TemplateMatch(candidate.route(), params);
            }
        }
        return null;
    }

    public void dispatch(HttpExchange exchange) throws IOException {
        try {
            if (devCors) {
                exchange.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
                exchange.getResponseHeaders().add("Access-Control-Allow-Headers",
                        "Authorization, Content-Type");
                exchange.getResponseHeaders().add("Access-Control-Allow-Methods",
                        "GET, POST, PUT, DELETE, OPTIONS");
            }
            if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
                respond(exchange, 204, "");
                return;
            }
            String path = exchange.getRequestURI().getPath();
            if (path.length() > 1 && path.endsWith("/")) {
                path = path.substring(0, path.length() - 1);
            }
            Route route = routes.get(new RouteKey(exchange.getRequestMethod(), path));
            Map<String, String> pathParams = null;
            if (route == null) {
                TemplateMatch match = matchTemplate(exchange.getRequestMethod(), path);
                if (match != null) {
                    route = match.route();
                    pathParams = match.pathParams();
                }
            }
            if (route == null) {
                respondJson(exchange, 404, ApiError.of("NOT_FOUND",
                        "未知接口: " + exchange.getRequestMethod() + " " + path));
                return;
            }
            if (route.requiresAuth() && !isAuthorized(exchange)) {
                respondJson(exchange, 401, ApiError.of("UNAUTHORIZED",
                        "未登录或 token 已过期"));
                return;
            }
            Map<String, String> params = parseQuery(exchange.getRequestURI().getRawQuery());
            if (pathParams != null) {
                params.putAll(pathParams); // 路径参数优先，覆盖同名 query 参数
            }
            route.handler().handle(exchange, params);
        } catch (Exception e) {
            respondJson(exchange, 500, ApiError.of("INTERNAL_ERROR", e.getClass().getSimpleName() + ": " + e.getMessage()));
        } finally {
            exchange.close();
        }
    }

    private boolean isAuthorized(HttpExchange exchange) {
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        if (header == null || !header.startsWith("Bearer ")) {
            return false;
        }
        return auth.validate(header.substring("Bearer ".length()).trim()) != null;
    }

    public static String bearerToken(HttpExchange exchange) {
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        if (header == null || !header.startsWith("Bearer ")) {
            return null;
        }
        return header.substring("Bearer ".length()).trim();
    }

    public static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> params = new HashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return params;
        }
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq < 0) {
                params.put(URLDecoder.decode(pair, StandardCharsets.UTF_8), "");
            } else {
                params.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                        URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
            }
        }
        return params;
    }

    public static void respondJson(HttpExchange exchange, int status, Object body) throws IOException {
        respond(exchange, status, JsonSupport.write(body), "application/json; charset=utf-8");
    }

    public static void respond(HttpExchange exchange, int status, String body) throws IOException {
        respond(exchange, status, body, "application/json; charset=utf-8");
    }

    public static void respond(HttpExchange exchange, int status, String body, String contentType)
            throws IOException {
        byte[] bytes = JsonSupport.utf8(body);
        exchange.getResponseHeaders().add("Content-Type", contentType);
        if (status == 204) {
            exchange.sendResponseHeaders(204, -1);
            return;
        }
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}