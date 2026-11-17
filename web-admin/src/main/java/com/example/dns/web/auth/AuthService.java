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

package com.example.dns.web.auth;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 管理员登录与 Bearer Token 会话：登录成功签发随机 token，TTL 过期自动失效。
 * 凭据在构造时由配置明文派生 PBKDF2 哈希，校验走常数时间比较。
 */
public final class AuthService {

    public record Session(String token, String username, long expiresAtEpochMs) {
    }

    private final String username;
    private final String passwordHash;
    private final long ttlMillis;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();

    public AuthService(String username, String password) {
        this(username, PasswordHasher.hash(Objects.requireNonNull(password, "password")),
                8 * 3_600_000L);
    }

    public AuthService(String username, String passwordHash, long ttlMillis) {
        this.username = Objects.requireNonNull(username, "username");
        this.passwordHash = Objects.requireNonNull(passwordHash, "passwordHash");
        this.ttlMillis = ttlMillis;
    }

    public String username() {
        return username;
    }

    public Session login(String user, String password) {
        purgeExpired();
        if (!constantTimeEquals(username, user) || !PasswordHasher.matches(password, passwordHash)) {
            return null;
        }
        String token = newToken();
        Session session = new Session(token, username, System.currentTimeMillis() + ttlMillis);
        sessions.put(token, session);
        return session;
    }

    public Session validate(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        Session session = sessions.get(token);
        if (session == null) {
            return null;
        }
        if (session.expiresAtEpochMs() < System.currentTimeMillis()) {
            sessions.remove(token);
            return null;
        }
        return session;
    }

    public boolean logout(String token) {
        return token != null && sessions.remove(token) != null;
    }

    public int activeSessions() {
        purgeExpired();
        return sessions.size();
    }

    private void purgeExpired() {
        long now = System.currentTimeMillis();
        sessions.values().removeIf(s -> s.expiresAtEpochMs() < now);
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return java.security.MessageDigest.isEqual(
                a.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                b.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static String newToken() {
        byte[] bytes = new byte[32];
        new java.security.SecureRandom().nextBytes(bytes);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}