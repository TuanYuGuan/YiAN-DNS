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
    /** P1-6：会话失效回调 ((username, keepToken) → 移除数；null=未装配，跳过即时失效）。 */
    private volatile java.util.function.BiFunction<String, String, Integer> sessionInvalidator;
    /** P1-6：内置管理员停用/改名的「判定+写入」互斥锁（单例+SQLite 单写者，防并发绕过防锁死）。 */
    private final Object adminLifecycleLock = new Object();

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
            // P1-6（仅合规开启）：内置管理员已停用 → 登录拒绝。放在凭据校验之后
            // （401 统一口径，不泄漏「账号存在但被停用」的状态差异，防枚举）。
            // 合规关闭时不进入——历史「DISABLED 但 config 凭据仍可登录」行为逐字节保留。
            if (level2 && adminRow != null && !adminRow.active()) {
                return null;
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

    /** 兼容旧 4 参调用（无改名）。 */
    public void updateUser(String operator, long id, String role, String status) {
        updateUser(operator, id, role, status, null);
    }

    /**
     * 编辑用户（角色/状态/重命名）。
     * <p>P1-6（仅 {@code compliance.level2Enabled=true}）：目标为内置管理员
     * （config 权威 adminUsername 对应行）时——停用须通过防锁死判定（系统中存在
     * 其他 ACTIVE 超管）且成功后立即失效其全部会话（Token 由 verify(rawToken) 的
     * active 复验拒绝）；重命名保留 id 与全部关联（先写 config 权威、DB 失败即回滚）。
     * 合规关闭时改名请求明确拒绝（历史无此能力），其余行为逐字节不变。</p>
     */
    public void updateUser(String operator, long id, String role, String status,
                           String newUsername) {
        try {
            SysUserRecord user = store.findById(id);
            if (user == null) {
                throw new IllegalArgumentException("用户不存在");
            }
            String rename = newUsername == null ? null : newUsername.trim();
            if (rename != null && rename.isEmpty()) {
                throw new IllegalArgumentException("新用户名不能为空白");
            }
            boolean level2 = level2Enabled();
            if (rename != null && !level2) {
                // 合规关闭：历史无改名能力——明确拒绝而非静默忽略（避免运维误以为已生效）
                throw new IllegalArgumentException("合规未开启：不支持重命名用户");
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
            boolean adminTarget = isConfigAdmin(user.username());
            boolean doRename = rename != null && !rename.equalsIgnoreCase(user.username());
            boolean doDisable = "DISABLED".equals(newStatus) && !"DISABLED".equals(user.status());
            if (level2 && adminTarget && (doRename || doDisable)) {
                // P1-6：内置管理员生命周期操作——单例锁内完成判定+写入（防并发绕过）
                synchronized (adminLifecycleLock) {
                    if (doDisable && doRename) {
                        throw new IllegalArgumentException(
                                "不允许同时停用并重命名内置管理员（请分两步执行）");
                    }
                    if (doDisable) {
                        disableConfigAdmin(operator, user);
                    } else {
                        renameConfigAdmin(operator, user, rename);
                    }
                }
                return;
            }
            store.updateRoleStatus(id, newRole, newStatus);
            audit(operator, "USER_UPDATE", user.username(),
                    "role=" + newRole + ",status=" + newStatus);
        } catch (SQLException e) {
            throw new IllegalStateException("更新用户失败", e);
        }
    }

    /**
     * P1-6：停用内置管理员（仅合规开启可达；调用方已持 {@link #adminLifecycleLock}）。
     * 防锁死 fail-closed：必须存在至少一个其他 ACTIVE 的 SUPER_ADMIN，否则拒绝操作；
     * 成功后立即失效该用户全部内存会话并审计（details 含被下线会话数）。
     * 角色保持不变（重新启用后语义一致）。
     */
    private void disableConfigAdmin(String operator, SysUserRecord admin) {
        try {
            if (countActiveSuperAdminsExcluding(admin.id()) < 1) {
                throw new IllegalArgumentException(
                        "防止锁死：系统中不存在其他可用的 SUPER_ADMIN，不能停用内置管理员；"
                                + "请先创建新的超级管理员账号");
            }
            store.updateRoleStatus(admin.id(), admin.role(), "DISABLED");
            int invalidated = invalidateSessions(admin.username());
            audit(operator, "USER_UPDATE", admin.username(),
                    "status=DISABLED, builtinAdmin=true, invalidatedSessions=" + invalidated);
        } catch (SQLException e) {
            throw new IllegalStateException("停用内置管理员失败", e);
        }
    }

    /**
     * P1-6：重命名内置管理员（仅合规开启可达；调用方已持 {@link #adminLifecycleLock}）。
     * 保留 id 与全部关联（permissions/tokens 按 userId 跟随；历史 audit_logs.username
     * 为文本快照不改写，改名事件 details 建立归属链）。写入顺序：先 config 权威
     * （与 persistAdminPassword 同模式）→ 后 DB rename；DB 失败即回滚 config，
     * 收敛到一致态（回滚也失败的极端双失败 → 新旧两名均可登录不锁死，审计留痕待人工修复）。
     * 改名不减损超管数量（同一账号仅换名），不要求其他超管存在。
     */
    private void renameConfigAdmin(String operator, SysUserRecord admin, String newName) {
        if (!newName.matches("[A-Za-z0-9_.-]{2,32}")) {
            throw new IllegalArgumentException("用户名仅允许字母、数字、_ . -，长度 2-32");
        }
        try {
            if (store.findByUsername(newName) != null) {
                throw new IllegalArgumentException("用户名已存在");
            }
            if (configManager != null) {
                try {
                    configManager.updateOverlay(java.util.Map.of(
                            "web", java.util.Map.of("adminUsername", newName)));
                } catch (Exception configFailure) {
                    throw new IllegalStateException(
                            "重命名内置管理员失败（配置写入被拒绝，数据库未变更）",
                            configFailure);
                }
            }
            try {
                store.renameUser(admin.id(), newName);
            } catch (SQLException | RuntimeException dbFailure) {
                if (configManager != null) {
                    try {
                        configManager.updateOverlay(java.util.Map.of(
                                "web", java.util.Map.of("adminUsername", admin.username())));
                    } catch (Exception rollbackFailure) {
                        audit(operator, "USER_UPDATE", admin.username(),
                                "rename failed and config rollback failed (manual repair needed)");
                    }
                }
                throw new IllegalStateException("重命名内置管理员失败（配置已回滚）", dbFailure);
            }
            int invalidated = invalidateSessions(admin.username());
            audit(operator, "USER_UPDATE", admin.username(),
                    "renamed=" + admin.username() + "->" + newName
                            + ", invalidatedSessions=" + invalidated);
        } catch (SQLException e) {
            throw new IllegalStateException("重命名内置管理员失败", e);
        }
    }

    /**
     * P1-6 防锁死计数：ACTIVE 且非本行的 SUPER_ADMIN 数量。
     * 既有 {@link #countSuperAdmins()} 不过滤 active（DISABLED 超管也计数），
     * 不可用于停用判定——本方法为专用口径。
     */
    private int countActiveSuperAdminsExcluding(long excludeId) throws SQLException {
        int count = 0;
        for (SysUserRecord user : store.listUsers()) {
            if ("SUPER_ADMIN".equals(user.role()) && user.active() && user.id() != excludeId) {
                count++;
            }
        }
        return count;
    }

    /** P1-6：立即失效某用户全部内存会话（回调未装配/失败均不阻断管理操作）。 */
    private int invalidateSessions(String username) {
        java.util.function.BiFunction<String, String, Integer> invalidator = this.sessionInvalidator;
        if (invalidator == null) {
            return 0;
        }
        try {
            Integer removed = invalidator.apply(username, null);
            return removed == null ? 0 : removed;
        } catch (RuntimeException e) {
            return 0;
        }
    }

    /**
     * P1-6：注入会话失效回调（生产装配 {@code auth::invalidateOtherSessions}，
     * keepToken=null 即移除该用户全部会话）。未注入时停用/改名不做即时失效
     * （Token 复验与登录拦截仍拦截，安全下限不变）。
     */
    public void setSessionInvalidator(
            java.util.function.BiFunction<String, String, Integer> sessionInvalidator) {
        this.sessionInvalidator = sessionInvalidator;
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