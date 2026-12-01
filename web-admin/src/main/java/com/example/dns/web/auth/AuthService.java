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

    /**
     * 时序侧信道诱饵哈希（用户名不存在时替代真实哈希参与比对）：
     * 与真实哈希同格式（pbkdf2$120000$…），保证 {@link PasswordHasher#matches}
     * 无论走真哈希还是诱饵都执行一次完整 PBKDF2（120000 迭代）。
     * 静态初始化一次，不产生每请求开销。
     */
    private static final String DECOY_HASH = PasswordHasher.hash("decoy-timing-guard");

    /**
     * 管理员登录（时序恒定版）。
     * <p>
     * <b>时序侧信道防御（MiMO 红队 P0）：</b>旧实现
     * {@code user != null && verifyPassword(...)} 依赖 {@code &&} 短路——用户名不存在时
     * 直接跳过约 100ms 的 PBKDF2 计算，攻击者可通过测量响应时间精准枚举有效用户名。
     * 现在无论用户名是否存在，都强制执行一次完整 PBKDF2（用户名不存在时对
     * {@link #DECOY_HASH} 诱饵哈希比对），成功/密码错/用户不存在三条路径的耗时差
     * 收敛到毫秒级，彻底堵死时序探测。密码为 null 同样以空串参与计算，
     * 避免 null 快速失败路径泄露信息。</p>
     *
     * @param user     尝试的用户名
     * @param password 尝试的密码
     * @return 会话；凭据不匹配（含用户名不存在）返回 null
     */
    public Session login(String user, String password) {
        purgeExpired();
        boolean usernameMatches = constantTimeEquals(username, user);
        boolean passwordMatches = PasswordHasher.matches(
                password == null ? "" : password,
                usernameMatches ? passwordHash : DECOY_HASH);
        if (!usernameMatches || !passwordMatches) {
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