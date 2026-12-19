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
import java.util.function.BooleanSupplier;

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
     * {@link #lastAccessAtMs} 用于等保二级空闲会话滑动过期（默认关闭，关闭时零行为变化）。
     * {@link #passwordExpiresAtMs} 为 H6 口令过期基准（登录时快照；0=不参与复验）：
     * 等保开启时 {@link #validate} 逐请求比对，过期或历史会话（0）一律拒绝。
     * 保留 3/5/6/7 参构造器以兼容旧调用（passwordExpiresAtMs 默认 0）。
     */
    public record Session(String token, String username, long expiresAtEpochMs,
                          String role, boolean passwordChangeRequired, String tokenName,
                          long lastAccessAtMs, long passwordExpiresAtMs) {

        public Session(String token, String username, long expiresAtEpochMs) {
            this(token, username, expiresAtEpochMs, Role.SUPER_ADMIN.name(), false, null,
                    System.currentTimeMillis(), 0L);
        }

        public Session(String token, String username, long expiresAtEpochMs, String role,
                       boolean passwordChangeRequired) {
            this(token, username, expiresAtEpochMs, role, passwordChangeRequired, null,
                    System.currentTimeMillis(), 0L);
        }

        public Session(String token, String username, long expiresAtEpochMs, String role,
                       boolean passwordChangeRequired, String tokenName) {
            this(token, username, expiresAtEpochMs, role, passwordChangeRequired, tokenName,
                    System.currentTimeMillis(), 0L);
        }

        public Session(String token, String username, long expiresAtEpochMs, String role,
                       boolean passwordChangeRequired, String tokenName, long lastAccessAtMs) {
            this(token, username, expiresAtEpochMs, role, passwordChangeRequired, tokenName,
                    lastAccessAtMs, 0L);
        }
    }

    /** 等保二级会话空闲超时默认值：15 分钟（仅开关开启时生效）。 */
    public static final long DEFAULT_IDLE_TIMEOUT_MS = 15L * 60_000L;

    private final String username;
    private final String passwordHash;
    private final long ttlMillis;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();

    /** 多用户凭据校验端口（null = 旧单账号模式）。 */
    private volatile CredentialVerifier credentialVerifier;
    /** API Token 校验端口（null = 不支持 API Token）。 */
    private volatile ApiTokenVerifier apiTokenVerifier;
    /** 合规开关供应器（null/关闭时保持历史行为：无空闲超时）。 */
    private volatile BooleanSupplier complianceProvider;
    /** 空闲超时毫秒（仅合规开启时生效；测试可注入短值）。 */
    private volatile long idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS;
    /**
     * P1-7 时间源（epoch 毫秒）：默认系统墙钟，行为与历史逐字节一致；可注入
     * （测试构造空闲/回拨场景零 sleep，装配层可对接未来配置）。所有会话时间判定
     * （绝对过期/空闲滑动/口令基准刷新）经 {@link #nowMs()} 统一取时，语义不分叉。
     */
    private volatile java.util.function.LongSupplier clock = System::currentTimeMillis;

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
     * 注入等保二级开关供应器（生产装配读取 {@code compliance.level2Enabled}）。
     * 开启后会话启用 15 分钟空闲滑动过期；关闭时行为与历史版本完全一致。
     *
     * @param provider 开关供应器（可为 null）
     */
    public void setComplianceProvider(BooleanSupplier provider) {
        this.complianceProvider = provider;
    }

    /**
     * 设置空闲超时毫秒（仅合规开启时生效；0 关闭）。供测试使用，生产保持默认 15 分钟。
     *
     * @param idleTimeoutMs 空闲超时毫秒
     */
    public void setIdleTimeoutMillis(long idleTimeoutMs) {
        this.idleTimeoutMs = Math.max(0L, idleTimeoutMs);
    }

    /**
     * P1-7：注入时间源（epoch 毫秒供应器）。默认 {@code System::currentTimeMillis}
     * 下全部行为与历史一致；测试注入步进/定值时钟以构造「空闲 16 分钟」「时钟回拨」
     * 场景，无需 sleep。仅管理面使用，不触碰 DNS 查询路径。
     *
     * @param clock 时间源（不可为 null）
     */
    public void setClock(java.util.function.LongSupplier clock) {
        this.clock = java.util.Objects.requireNonNull(clock, "clock");
    }

    /** 当前毫秒（统一时基；默认=系统墙钟）。 */
    private long nowMs() {
        return clock.getAsLong();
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
                    nowMs() + ttlMillis, verified.role(),
                    verified.passwordChangeRequired(), null, nowMs(),
                    verified.passwordExpiresAtMs());
            sessions.put(token, session);
            return session;
        }
        // P1-H1 运行期守卫（fail-closed）：合规开启但多用户凭据校验器未装配
        //（userService 缺失，或运行期热切换打开合规）时拒绝一切登录，绝不回退
        // 旧单账号路径——单账号绕过 P0-1 口令策略与等保唯一标识要求。
        // 合规关闭时本分支不进入，单账号行为与历史版本完全一致。
        if (complianceProvider != null && complianceProvider.getAsBoolean()) {
            return null;
        }
        boolean usernameMatches = constantTimeEquals(username, user);
        boolean passwordMatches = PasswordHasher.matches(
                password == null ? "" : password,
                usernameMatches ? passwordHash : DECOY_HASH);
        if (!usernameMatches || !passwordMatches) {
            return null;
        }
        String token = newToken();
        long created = nowMs();
        Session session = new Session(token, username, created + ttlMillis,
                Role.SUPER_ADMIN.name(), false, null, created);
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
        boolean level2 = complianceProvider != null && complianceProvider.getAsBoolean();
        Session session = sessions.get(token);
        if (session != null) {
            long now = nowMs();
            boolean expired = session.expiresAtEpochMs() < now;
            // P1-7：空闲判定增加回拨 fail-closed——墙钟回拨到上次活动时刻之前
            // （now < lastAccess，NTP 校正/手工调钟均触发）按空闲失效处理，
            // 不得让会话借时钟异常带病存活；正常前进时钟零影响（等号边界按
            // 严格大于判定，恰满 15 分钟仍在宽限内）。合规关闭恒 false（历史）。
            boolean idle = level2 && idleTimeoutMs > 0
                    && (now - session.lastAccessAtMs() > idleTimeoutMs
                    || now < session.lastAccessAtMs());
            // H6 口令有效期复验（仅等保开启）：
            //  - pcr=false（正常态会话）：快照 0 = 合规关闭期建立的历史会话（无法事后评估
            //    策略）→ 拒绝；快照 >0 → 按 90 天比对，过期即拒并移除（要求重新登录）。
            //  - pcr=true（登录时已引导强制改密）：豁免本层拒绝——否则过期用户新会话
            //    会在触达 409 改密白名单前被 401 移除形成死锁；该会话由既有
            //    enforcePasswordChange 409 闸门限制在 change-password 白名单内，
            //    改密成功后 clearPasswordChangeRequired 刷新快照恢复常态。
            // 合规关闭时本条件恒 false，历史行为逐字节不变。
            boolean passwordExpired = level2 && !session.passwordChangeRequired()
                    && (session.passwordExpiresAtMs() <= 0L
                    || now > session.passwordExpiresAtMs());
            if (expired || idle || passwordExpired) {
                sessions.remove(token);
            } else {
                if (level2 && idleTimeoutMs > 0) {
                    // 滑动过期：每次有效访问刷新 lastAccessAt（口令过期基准随之透传）
                    Session touched = new Session(session.token(), session.username(),
                            session.expiresAtEpochMs(), session.role(),
                            session.passwordChangeRequired(), session.tokenName(), now,
                            session.passwordExpiresAtMs());
                    sessions.put(token, touched);
                    return touched;
                }
                return session;
            }
        }
        ApiTokenVerifier verifier = this.apiTokenVerifier;
        if (verifier != null) {
            ApiTokenVerifier.Resolved resolved = verifier.verify(token);
            if (resolved != null) {
                // Token 鉴权同样携带所属用户的强制改密标记（红线3：Token 场景不绕过闸门）；
                // Token 无内存会话，不受空闲滑动过期影响（其生命周期由 expires_at 控制）；
                // 口令有效期复验在 UserService.verify(rawToken) 内完成（过期 → 本处 null → 401），
                // 故快照给 MAX_VALUE 豁免会话层比对，避免误拒
                return new Session(token, resolved.username(), Long.MAX_VALUE,
                        resolved.role(), resolved.mustChangePassword(), resolved.tokenName(),
                        nowMs(), Long.MAX_VALUE);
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
     * <p>H6：改密成功即口令基准更新——同步把口令过期快照刷新为 {@code now+90d}
     * （等保开启）或 0（关闭，回归历史），否则过期会话改密后仍被复验拒绝。</p>
     *
     * @param token 当前会话令牌
     */
    public void clearPasswordChangeRequired(String token) {
        if (token == null) {
            return;
        }
        boolean level2 = complianceProvider != null && complianceProvider.getAsBoolean();
        long passwordExpiresAt = level2
                ? nowMs() + PasswordPolicy.MAX_AGE_MS : 0L;
        sessions.computeIfPresent(token, (key, session) -> new Session(session.token(),
                session.username(), session.expiresAtEpochMs(), session.role(), false,
                session.tokenName(), session.lastAccessAtMs(), passwordExpiresAt));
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
        long now = nowMs();
        boolean level2 = complianceProvider != null && complianceProvider.getAsBoolean();
        // P1-7：与 validate 同口径的空闲+回拨 fail-closed（now < lastAccess 一并清理）
        sessions.values().removeIf(s -> s.expiresAtEpochMs() < now
                || (level2 && idleTimeoutMs > 0
                        && (now - s.lastAccessAtMs() > idleTimeoutMs
                        || now < s.lastAccessAtMs())));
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