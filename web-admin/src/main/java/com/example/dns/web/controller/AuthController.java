package com.example.dns.web.controller;

import com.example.dns.web.auth.AuthService;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.LoginRequest;
import com.example.dns.web.dto.LoginResponse;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpExchange;

import java.util.Map;

/**
 * 认证控制器：POST /api/auth/login（匿名）、POST /api/auth/logout、GET /api/auth/me（需 Bearer）。
 */
public final class AuthController {

    private final AuthService auth;

    public AuthController(AuthService auth) {
        this.auth = auth;
    }

    public void register(HttpRouter router) {
        router.anonymous("POST", "/api/auth/login", this::login);
        router.post("/api/auth/logout", this::logout);
        router.get("/api/auth/me", this::me);
    }

    private void login(HttpExchange exchange, Map<String, String> query) throws Exception {
        LoginRequest request = JsonSupport.read(exchange.getRequestBody(), LoginRequest.class);
        AuthService.Session session = auth.login(
                request == null ? null : request.username(),
                request == null ? null : request.password());
        if (session == null) {
            HttpRouter.respondJson(exchange, 401,
                    ApiError.of("BAD_CREDENTIALS", "用户名或密码错误"));
            return;
        }
        HttpRouter.respondJson(exchange, 200,
                new LoginResponse(session.token(), session.username(), session.expiresAtEpochMs()));
    }

    private void logout(HttpExchange exchange, Map<String, String> query) throws Exception {
        boolean removed = auth.logout(HttpRouter.bearerToken(exchange));
        HttpRouter.respondJson(exchange, 200, Map.of("loggedOut", removed));
    }

    private void me(HttpExchange exchange, Map<String, String> query) throws Exception {
        AuthService.Session session = auth.validate(HttpRouter.bearerToken(exchange));
        HttpRouter.respondJson(exchange, 200, Map.of(
                "username", session.username(),
                "expiresAtEpochMs", session.expiresAtEpochMs(),
                "activeSessions", auth.activeSessions()));
    }
}