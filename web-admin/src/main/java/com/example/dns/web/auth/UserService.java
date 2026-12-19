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

import com.example.dns.config.DnsConfigManager;
import com.example.dns.storage.AuditLogService;
import com.example.dns.storage.SysTokenRecord;
import com.example.dns.storage.SysUserRecord;
import com.example.dns.storage.UserStoreService;

import java.sql.SQLException;
import java.util.List;

/**
 * 多用户与 API Token 业务服务：登录凭据校验、用户 CRUD、改密、Token 生成/校验/撤销。
 * <p>
 * 同时实现 {@link CredentialVerifier}（供 {@link AuthService} 校验登录密码）与
 * {@link ApiTokenVerifier}（供 {@link AuthService} 校验 API Token）。所有写操作均记审计，
 * 操作人取调用方解析出的真实用户名（Session 或 Token 所属用户）。
 */
public final class UserService implements CredentialVerifier, ApiTokenVerifier {

    /** 时序侧信道诱饵哈希：用户名不存在时同样执行一次完整 PBKDF2。 */
    private static final String DECOY_HASH = PasswordHasher.hash("decoy-timing-guard");
    /** 默认管理员保留用户名：永远不可删除。 */
    private static final String RESERVED_ADMIN = "admin";
    /** Token 最后使用时间的写入节流窗口（毫秒）：避免每个请求都抢写锁。 */
    private static final long TOUCH_THROTTLE_MS = 60_000L;

    private final UserStoreService store;
    private final AuditLogService auditLog;
    /** 配置管理器（可为 null）：非 null 时管理员账号凭据以 config.yaml 为权威。 */
    private final DnsConfigManager configManager;

    public UserService(UserStoreService store, AuditLogService auditLog) {
        this(store, auditLog, null);
    }

    public UserService(UserStoreService store, AuditLogService auditLog,
                       DnsConfigManager configManager) {
        this.store = store;
        this.auditLog = auditLog;
        this.configManager = configManager;
    }

    // ===================== 登录凭据校验 =====================

    @Override
    public CredentialVerifier.Verified verify(String username, String rawPassword) {
        String name = username == null ? "" : username.trim();
        String provided = rawPassword == null ? "" : rawPassword;
        long now = System.currentTimeMillis();
        boolean level2 = level2Enabled();
        // 管理员账号：凭据权威在 config.yaml（迁移后哈希、迁移前明文），角色固定 SUPER_ADMIN
        if (isConfigAdmin(name)) {
            if (!matchesConfigAdmin(provided)) {
                return null;
            }
            SysUserRecord adminRow;
            try {
                adminRow = store.findByUsername(configAdminUsername());
            } catch (SQLException e) {
                adminRow = null;
            }
            long last = seedIfUnknown(adminRow, now, level2);
            return new CredentialVerifier.Verified(name, Role.SUPER_ADMIN.name(),
                    adminMustChangePassword(provided),
                    PasswordPolicy.passwordExpiresAt(last, level2));
        }
        // 其他用户走 sys_users
        SysUserRecord user;
        try {
            user = store.findByUsername(name);
        } catch (SQLException e) {
            return null;
        }
        // 时序恒定：无论用户是否存在都执行一次完整 PBKDF2（不存在时对诱饵哈希比对）
        String storedHash = user == null ? DECOY_HASH : user.passwordHash();
        boolean matches = PasswordHasher.matches(provided, storedHash);
        if (user == null || !matches || !user.active()) {
            return null;
        }
        long last = seedIfUnknown(user, now, level2);
        return new CredentialVerifier.Verified(user.username(), user.role(),
                PasswordPolicy.needsChange(user.username(), provided, last,
                        user.mustChangePassword(), now, level2),
                PasswordPolicy.passwordExpiresAt(last, level2));
    }

    /**
     * H6 种子化口令修改基准（登录成功后调用，每用户一生最多写一次）：
     * {@code last_password_change=0} 且等保开启 → 条件 UPDATE 写入 {@code now}
     * （{@code WHERE last_password_change=0} 幂等，不覆盖已知基准）；写入失败不阻断登录
     * （会话快照仍按 now 起算，下次登录重试种子化）。
     * 等保关闭 → 不写库，0 保持历史状态（回归）。
     *
     * @return 口令修改基准时间（0=未知且未种子化）
     */
    private long seedIfUnknown(SysUserRecord row, long now, boolean level2) {
        if (row == null) {
            return 0L;
        }
        if (row.lastPasswordChange() > 0L) {
            return row.lastPasswordChange();
        }
        if (!level2) {
            return 0L;
        }
        try {
            store.seedLastPasswordChange(row.id(), now);
        } catch (SQLException ignored) {
            // 种子化失败不阻断登录
        }
        return now;
    }

    /** 是否为 config 权威的管理员账号。 */
    private boolean isConfigAdmin(String username) {
        String admin = configAdminUsername();
        return admin != null && username != null && admin.equals(username);
    }

    /** 当前配置中的管理员用户名（未注入 config 返回 null）。 */
    private String configAdminUsername() {
        return configManager == null ? null : configManager.current().web().adminUsername();
    }

    /** 当前配置中的管理员密码（明文或哈希，config 权威）。 */
    private String configAdminPassword() {
        return configManager == null ? null : configManager.current().web().adminPassword();
    }

    /**
     * 比对管理员密码（config 权威）：哈希走常数时间 PBKDF2；明文（迁移前）走常数时间比较，
     * 并补跑一次诱饵 PBKDF2 收敛与哈希分支的耗时（时序侧信道防御）。
     */
    private boolean matchesConfigAdmin(String provided) {
        String configured = configAdminPassword();
        if (configured == null) {
            return false;
        }
        if (PasswordHasher.isHash(configured)) {
            return PasswordHasher.matches(provided, configured);
        }
        boolean plainMatches = constantTimeEquals(configured, provided);
        PasswordHasher.matches(provided, DECOY_HASH); // 补跑诱饵，收敛耗时
        return plainMatches;
    }

    /** 管理员是否需强制改密（以 sys_users.admin 行标志 + 等保二端口令策略为准；行缺失保守视为需改）。 */
    private boolean adminMustChangePassword(String provided) {
        try {
            SysUserRecord admin = store.findByUsername(configAdminUsername());
            if (admin == null) {
                return true;
            }
            return PasswordPolicy.needsChange(admin.username(), provided,
                    admin.lastPasswordChange(), admin.mustChangePassword(),
                    System.currentTimeMillis(), level2Enabled());
        } catch (SQLException e) {
            return false; // 读失败不阻断登录，按无需改密降级
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return java.security.MessageDigest.isEqual(
                a.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                b.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    // ===================== API Token 校验 =====================

    @Override
    public ApiTokenVerifier.Resolved verify(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            return null;
        }
        try {
            SysTokenRecord token = store.findTokenByHash(TokenCrypto.sha256Hex(rawToken));
            long now = System.currentTimeMillis();
            if (token == null || !token.usable(now)) {
                return null;
            }
            SysUserRecord user = store.findById(token.userId());
            if (user == null || !user.active()) {
                return null;
            }
            // H6：所属用户口令已过 90 天有效期 → Token 鉴权失败（AuthService 返回 null →
            // HTTP 401，与 Token 无效语义一致）；合规关闭时 expired 恒 false，历史行为不变
            if (PasswordPolicy.expired(user.lastPasswordChange(), now, level2Enabled())) {
                return null;
            }
            if (now - token.lastUsedAt() > TOUCH_THROTTLE_MS) {
                try {
                    store.touchTokenUsed(token.id(), now);
                } catch (SQLException ignored) {
                    // 最后使用时间写入失败不影响鉴权主链路
                }
            }
            return new ApiTokenVerifier.Resolved(user.username(), user.role(), token.tokenName(),
                    user.mustChangePassword());
        } catch (SQLException e) {
            return null;
        }
    }

    // ===================== 用户管理 =====================

    public List<SysUserRecord> listUsers() throws SQLException {
        return store.listUsers();
    }

    public SysUserRecord getUser(long id) throws SQLException {
        return store.findById(id);
    }

    /** 按用户名取用户 id（不存在返回 -1）。 */
    public long userIdOf(String username) throws SQLException {
        SysUserRecord user = store.findByUsername(username == null ? "" : username);
        return user == null ? -1L : user.id();
    }

    public long createUser(String operator, String username, String password, String role,
                           boolean mustChangePassword) {
        String name = username == null ? "" : username.trim();
        if (!name.matches("[A-Za-z0-9_.-]{2,32}")) {
            throw new IllegalArgumentException("用户名仅允许字母、数字、_ . -，长度 2-32");
        }
        validatePassword(name, password);
        String normalizedRole = role == null ? "" : role.trim().toUpperCase();
        if (!Role.isValid(normalizedRole)) {
            throw new IllegalArgumentException("角色非法（SUPER_ADMIN / ADMIN / VIEWER）");
        }
        try {
            if (store.findByUsername(name) != null) {
                throw new IllegalArgumentException("用户名已存在");
            }
            long id = store.insertUser(name, PasswordHasher.hash(password), normalizedRole,
                    mustChangePassword);
            audit(operator, "USER_CREATE", name, "role=" + normalizedRole);
            return id;
        } catch (SQLException e) {
            throw new IllegalStateException("创建用户失败", e);
        }
    }

    public void updateUser(String operator, long id, String role, String status) {
        try {
            SysUserRecord user = store.findById(id);
            if (user == null) {
                throw new IllegalArgumentException("用户不存在");
            }
            String newRole = role == null || role.isBlank() ? user.role() : role.trim().toUpperCase();
            if (!Role.isValid(newRole)) {
                throw new IllegalArgumentException("角色非法");
            }
            String newStatus = status == null || status.isBlank()
                    ? user.status() : status.trim().toUpperCase();
            if (!"ACTIVE".equals(newStatus) && !"DISABLED".equals(newStatus)) {
                throw new IllegalArgumentException("状态非法（ACTIVE / DISABLED）");
            }
            if ("SUPER_ADMIN".equals(user.role()) && !"SUPER_ADMIN".equals(newRole)
                    && countSuperAdmins() <= 1) {
                throw new IllegalArgumentException("不能降级唯一超级管理员");
            }
            store.updateRoleStatus(id, newRole, newStatus);
            audit(operator, "USER_UPDATE", user.username(),
                    "role=" + newRole + ",status=" + newStatus);
        } catch (SQLException e) {
            throw new IllegalStateException("更新用户失败", e);
        }
    }

    public void deleteUser(String operator, long id) {
        try {
            SysUserRecord user = store.findById(id);
            if (user == null) {
                throw new IllegalArgumentException("用户不存在");
            }
            if (RESERVED_ADMIN.equals(user.username())) {
                throw new IllegalArgumentException("默认管理员 admin 不可删除");
            }
            if ("SUPER_ADMIN".equals(user.role()) && countSuperAdmins() <= 1) {
                throw new IllegalArgumentException("不能删除唯一超级管理员");
            }
            store.deleteUser(id);
            audit(operator, "USER_DELETE", user.username(), "");
        } catch (SQLException e) {
            throw new IllegalStateException("删除用户失败", e);
        }
    }

    /** 管理员重置指定用户密码（无需旧密码；不强制再次改密）。 */
    public void resetPassword(String operator, long userId, String newPassword) {
        try {
            SysUserRecord user = store.findById(userId);
            if (user == null) {
                throw new IllegalArgumentException("用户不存在");
            }
            validatePassword(user.username(), newPassword);
            store.updatePassword(userId, PasswordHasher.hash(newPassword), false);
            audit(operator, "PASSWORD_RESET", user.username(), "");
        } catch (SQLException e) {
            throw new IllegalStateException("重置密码失败", e);
        }
    }

    /** 用户自助改密（按用户名解析用户 id 后委托 userId 版本）。 */
    public void changeOwnPassword(String operator, String username, String oldPassword,
                                  String newPassword) {
        try {
            SysUserRecord user = store.findByUsername(username == null ? "" : username);
            if (user == null) {
                throw new IllegalArgumentException("用户不存在");
            }
            changeOwnPassword(operator, user.id(), oldPassword, newPassword);
        } catch (SQLException e) {
            throw new IllegalStateException("修改密码失败", e);
        }
    }

    /**
     * 用户自助改密（校验旧密码 + 复杂度）。
     * 管理员账号：新密码写回 config.yaml（权威）并同步 sys_users 副本、清强制改密标志；
     * 其他用户：写回 sys_users。
     */
    public void changeOwnPassword(String operator, long userId, String oldPassword,
                                  String newPassword) {
        try {
            SysUserRecord user = store.findById(userId);
            if (user == null) {
                throw new IllegalArgumentException("用户不存在");
            }
            String currentHash = isConfigAdmin(user.username())
                    ? configAdminPassword() : user.passwordHash();
            if (!matchesStored(oldPassword, currentHash)) {
                throw new IllegalArgumentException("原密码不正确");
            }
            validateChangePassword(oldPassword, newPassword, null);
            if (level2Enabled()) {
                // 既有 12-128 四类规则保留（更严），此处补等保二级的用户名/弱口令红线
                PasswordPolicy.validate(user.username(), newPassword, true);
            }
            String newHash = PasswordHasher.hash(newPassword);
            if (isConfigAdmin(user.username())) {
                persistAdminPassword(newHash); // 权威写回 config.yaml（失败即中止，不动 sys_users）
            }
            store.updatePassword(userId, newHash, false);
            audit(operator, "PASSWORD_CHANGED", user.username(), "");
        } catch (SQLException e) {
            throw new IllegalStateException("修改密码失败", e);
        }
    }

    /** 明文/哈希双态比对（兼容迁移前明文与迁移后哈希）。 */
    private static boolean matchesStored(String provided, String stored) {
        if (provided == null || stored == null) {
            return false;
        }
        return PasswordHasher.isHash(stored)
                ? PasswordHasher.matches(provided, stored)
                : constantTimeEquals(stored, provided);
    }

    /** 管理员新密码写回 config.yaml（经 updateOverlay：校验→落盘→应用内存三步原子）。 */
    private void persistAdminPassword(String newHash) {
        if (configManager == null) {
            return; // 未注入 config（降级）：仅 sys_users
        }
        try {
            configManager.updateOverlay(
                    java.util.Map.of("web", java.util.Map.of("adminPassword", newHash)));
        } catch (Exception e) {
            throw new IllegalStateException("管理员密码写回 config.yaml 失败: " + e.getMessage(), e);
        }
    }

    /**
     * 改密复杂度与一致性校验（后端纵深，与前端规则一致）：
     * 长度 12-128、含大写/小写/数字/符号、新旧不同、确认一致（confirm 传入时）。
     */
    public static void validateChangePassword(String oldPassword, String newPassword,
                                              String confirmPassword) {
        if (newPassword == null || newPassword.length() < 12 || newPassword.length() > 128) {
            throw new IllegalArgumentException("新密码长度必须为 12-128 字符");
        }
        if (!newPassword.matches(".*[A-Z].*") || !newPassword.matches(".*[a-z].*")
                || !newPassword.matches(".*\\d.*") || !newPassword.matches(".*[^A-Za-z0-9].*")) {
            throw new IllegalArgumentException("新密码必须包含大写字母、小写字母、数字和符号");
        }
        if (newPassword.equals(oldPassword)) {
            throw new IllegalArgumentException("新密码不能与旧密码相同");
        }
        if (confirmPassword != null && !confirmPassword.equals(newPassword)) {
            throw new IllegalArgumentException("两次输入的新密码不一致");
        }
    }

    /** 撤销某用户名下全部有效 Token（改密联动失效）。返回撤销数量。 */
    public int revokeAllTokens(String operator, long userId) {
        try {
            SysUserRecord user = store.findById(userId);
            int revoked = store.revokeAllTokensByUser(userId);
            if (revoked > 0) {
                audit(operator, "TOKEN_REVOKE_ALL",
                        user == null ? ("uid=" + userId) : user.username(), "count=" + revoked);
            }
            return revoked;
        } catch (SQLException e) {
            throw new IllegalStateException("撤销 Token 失败", e);
        }
    }

    // ===================== Token 管理 =====================

    public List<SysTokenRecord> listTokens(long userId) throws SQLException {
        return store.listTokens(userId);
    }

    /**
     * 生成 API Token：明文仅在本次返回值中出现一次，数据库只存 SHA-256 哈希。
     */
    public TokenIssued issueToken(String operator, long userId, String tokenName, Long expiresAt) {
        String name = tokenName == null ? "" : tokenName.trim();
        if (name.isEmpty() || name.length() > 64) {
            throw new IllegalArgumentException("Token 名称不能为空且不超过 64 字符");
        }
        long exp = expiresAt == null ? 0L : expiresAt;
        if (exp != 0L && exp <= System.currentTimeMillis()) {
            throw new IllegalArgumentException("过期时间必须晚于当前时间");
        }
        try {
            SysUserRecord user = store.findById(userId);
            if (user == null) {
                throw new IllegalArgumentException("用户不存在");
            }
            String plaintext = TokenCrypto.generatePlaintext();
            long id = store.insertToken(userId, name, TokenCrypto.sha256Hex(plaintext), exp);
            audit(operator, "TOKEN_CREATE", user.username(), "token=" + name);
            return new TokenIssued(id, name, plaintext, exp, System.currentTimeMillis());
        } catch (SQLException e) {
            throw new IllegalStateException("生成 Token 失败", e);
        }
    }

    public boolean revokeToken(String operator, long userId, long tokenId) {
        try {
            SysUserRecord user = store.findById(userId);
            boolean revoked = store.revokeToken(userId, tokenId);
            if (revoked) {
                audit(operator, "TOKEN_REVOKE",
                        user == null ? ("uid=" + userId) : user.username(), "tokenId=" + tokenId);
            }
            return revoked;
        } catch (SQLException e) {
            throw new IllegalStateException("撤销 Token 失败", e);
        }
    }

    // ===================== 内部辅助 =====================

    private int countSuperAdmins() throws SQLException {
        int count = 0;
        for (SysUserRecord user : store.listUsers()) {
            if ("SUPER_ADMIN".equals(user.role())) {
                count++;
            }
        }
        return count;
    }

    private void validatePassword(String username, String password) {
        PasswordPolicy.validate(username, password, level2Enabled());
    }

    /** 等保二级合规开关（缺失配置/旧装配时按关闭处理，行为与历史版本一致）。 */
    private boolean level2Enabled() {
        return configManager != null && configManager.current().compliance().level2Enabled();
    }

    private void audit(String operator, String action, String target, String details) {
        if (auditLog == null) {
            return;
        }
        auditLog.record(operator == null ? "anonymous" : operator, "", action, target,
                details == null ? "" : details);
    }

    /**
     * 新签发 Token 的结果（{@link #token()} 为明文，只返回一次）。
     *
     * @param id         Token 主键
     * @param tokenName  Token 名称
     * @param token      Token 明文（仅此一次）
     * @param expiresAt  过期时间（0=永不过期）
     * @param createdAt  创建时间
     */
    public record TokenIssued(long id, String tokenName, String token, long expiresAt,
                              long createdAt) {
    }
}