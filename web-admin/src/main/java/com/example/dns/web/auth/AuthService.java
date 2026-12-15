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
 * 登录会话与 Bearer 鉴权中心。支持两种凭据来源，行为向后兼容：
 * <ul>
 *   <li><b>旧单账号模式</b>（未注入 {@link CredentialVerifier}）：构造时由配置明文派生
 *       PBKDF2 哈希，校验走常数时间比较——行为与改造前完全一致；</li>
 *   <li><b>多用户模式</b>（注入 {@link CredentialVerifier}）：登录委托给 SQLite 用户体系，
 *       会话携带角色与强制改密标志。</li>
 * </ul>
 * 另外，{@link #validate} 在内存会话未命中时可回退到 {@link ApiTokenVerifier}，
 * 使 API Token 与 Bearer 会话并存：浏览器用 Session，脚本/自动化用 Token。
 */
public final class AuthService {

    /**
     * 会话快照。多用户模式下 {@link #role} 为账户角色、{@link #passwordChangeRequired}
     * 标记强制改密；API Token 命中产生的会话 {@link #tokenName} 非空、不做强制改密。
     * 保留三参构造器以兼容旧调用（角色默认 SUPER_ADMIN、无需改密）。
     */
    public record Session(String token, String username, long expiresAtEpochMs,
                          String role, boolean passwordChangeRequired, String tokenName) {

        public Session(String token, String username, long expiresAtEpochMs) {
            this(token, username, expiresAtEpochMs, Role.SUPER_ADMIN.name(), false, null);
        }

        public Session(String token, String username, long expiresAtEpochMs, String role,
                       boolean passwordChangeRequired) {
            this(token, username, expiresAtEpochMs, role, passwordChangeRequired, null);
        }
    }

    private final String username;
    private final String passwordHash;
    private final long ttlMillis;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();

    /** 多用户凭据校验端口（null = 旧单账号模式）。 */
    private volatile CredentialVerifier credentialVerifier;
    /** API Token 校验端口（null = 不支持 API Token）。 */
    private volatile ApiTokenVerifier apiTokenVerifier;

    public AuthService(String username, String password) {
        // password 可能是明文（旧配置）或哈希（迁移后）：hashOrKeep 防二次哈希
        this(username, PasswordHasher.hashOrKeep(Objects.requireNonNull(password, "password")),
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
     * 启用多用户模式：登录凭据改由 {@code verifier} 校验（SQLite 用户体系）。
     * 未调用时保持旧单账号行为。
     */
    public void useCredentialVerifier(CredentialVerifier verifier) {
        this.credentialVerifier = verifier;
    }

    /** 启用 API Token 鉴权：{@link #validate} 在会话未命中时回退到 Token 校验。 */
    public void useApiTokenVerifier(ApiTokenVerifier verifier) {
        this.apiTokenVerifier = verifier;
    }

    /**
     * 时序侧信道诱饵哈希（旧单账号模式下用户名不存在时替代真实哈希参与比对）。
     * 多用户模式由 {@link CredentialVerifier} 内部处理等价的诱饵逻辑。
     */
    private static final String DECOY_HASH = PasswordHasher.hash("decoy-timing-guard");

    /**
     * 登录（时序恒定版）。
     * <p>多用户模式下委托 {@link CredentialVerifier#verify}；否则沿用旧单账号校验，
     * 用户名不存在时同样执行一次完整 PBKDF2（对 {@link #DECOY_HASH}）以防用户名枚举。</p>
     *
     * @param user     尝试的用户名
     * @param password 尝试的密码
     * @return 会话；凭据不匹配（含用户名不存在/已禁用）返回 null
     */
    public Session login(String user, String password) {
        purgeExpired();
        CredentialVerifier verifier = this.credentialVerifier;
        if (verifier != null) {
            CredentialVerifier.Verified verified = verifier.verify(user, password);
            if (verified == null) {
                return null;
            }
            String token = newToken();
            Session session = new Session(token, verified.username(),
                    System.currentTimeMillis() + ttlMillis, verified.role(),
                    verified.passwordChangeRequired());
            sessions.put(token, session);
            return session;
        }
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

    /**
     * 校验 Bearer 令牌：先查内存会话（过期即清理），未命中再回退到 API Token 校验。
     *
     * @param token 原始令牌（会话 token 或 API Token 明文）
     * @return 有效会话；无效返回 null
     */
    public Session validate(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        Session session = sessions.get(token);
        if (session != null) {
            if (session.expiresAtEpochMs() < System.currentTimeMillis()) {
                sessions.remove(token);
            } else {
                return session;
            }
        }
        ApiTokenVerifier verifier = this.apiTokenVerifier;
        if (verifier != null) {
            ApiTokenVerifier.Resolved resolved = verifier.verify(token);
            if (resolved != null) {
                // Token 鉴权同样携带所属用户的强制改密标记（红线3：Token 场景不绕过闸门）
                return new Session(token, resolved.username(), Long.MAX_VALUE,
                        resolved.role(), resolved.mustChangePassword(), resolved.tokenName());
            }
        }
        return null;
    }

    public boolean logout(String token) {
        return token != null && sessions.remove(token) != null;
    }

    /**
     * 修改密码成功后清除指定会话的强制改密标志：同一会话无需重新登录即可继续访问
     * （强制改密闸门读取的是会话快照，须随之刷新）。
     *
     * @param token 当前会话令牌
     */
    public void clearPasswordChangeRequired(String token) {
        if (token == null) {
            return;
        }
        sessions.computeIfPresent(token, (key, session) -> new Session(session.token(),
                session.username(), session.expiresAtEpochMs(), session.role(), false,
                session.tokenName()));
    }

    /**
     * 改密后失效指定用户的其他会话（保留 {@code keepToken} 当前会话）。
     *
     * @param username  用户名
     * @param keepToken 需保留的当前会话令牌（可为 null，表示全部移除该用户会话）
     * @return 实际移除的会话数
     */
    public int invalidateOtherSessions(String username, String keepToken) {
        if (username == null) {
            return 0;
        }
        int removed = 0;
        for (Map.Entry<String, Session> entry : sessions.entrySet()) {
            Session session = entry.getValue();
            if (username.equals(session.username()) && !entry.getKey().equals(keepToken)) {
                if (sessions.remove(entry.getKey(), session)) {
                    removed++;
                }
            }
        }
        return removed;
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