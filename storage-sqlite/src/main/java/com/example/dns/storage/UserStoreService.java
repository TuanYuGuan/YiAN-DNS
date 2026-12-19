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

package com.example.dns.storage;

import java.sql.SQLException;
import java.util.List;

/**
 * 用户与 API Token 存储门面：把 {@code sys_users} / {@code sys_tokens} 两张表的
 * 读写收敛到一个组件，全部经 {@link SqliteStorage} 的写锁 + 事务串行化。
 * <p>
 * 本类只做纯存储操作，不含任何鉴权/哈希逻辑（PBKDF2、SHA-256 由 web-admin 认证层负责）：
 * 这样存储层零安全策略泄漏，认证逻辑可独立单测。
 */
public final class UserStoreService {

    private final SqliteStorage storage;
    private final SysUserDao userDao;
    private final SysTokenDao tokenDao;
    private final SysUserPermissionDao permissionDao;

    UserStoreService(SqliteStorage storage, SysUserDao userDao, SysTokenDao tokenDao,
                     SysUserPermissionDao permissionDao) {
        this.storage = storage;
        this.userDao = userDao;
        this.tokenDao = tokenDao;
        this.permissionDao = permissionDao;
    }

    // ===================== 用户 =====================

    /** 若指定用户名不存在则插入默认管理员（幂等）；返回是否实际创建。 */
    public boolean ensureDefaultAdmin(String username, String passwordHash, String role)
            throws SQLException {
        return storage.executeWrite(connection -> {
            if (userDao.findByUsername(connection, username) != null) {
                return false;
            }
            long now = System.currentTimeMillis();
            userDao.insert(connection, new SysUserRecord(0L, username, passwordHash,
                    role, "ACTIVE", true, now, now, now));
            return true;
        });
    }

    public SysUserRecord findByUsername(String username) throws SQLException {
        return storage.executeRead(connection -> userDao.findByUsername(connection, username));
    }

    public SysUserRecord findById(long id) throws SQLException {
        return storage.executeRead(connection -> userDao.findById(connection, id));
    }

    public List<SysUserRecord> listUsers() throws SQLException {
        return storage.executeRead(userDao::list);
    }

    public long countUsers() throws SQLException {
        return storage.executeRead(userDao::count);
    }

    /** 插入用户，返回自增主键。 */
    public long insertUser(String username, String passwordHash, String role,
                           boolean mustChangePassword) throws SQLException {
        return storage.executeWrite(connection -> {
            long now = System.currentTimeMillis();
            return userDao.insert(connection, new SysUserRecord(0L, username, passwordHash,
                    role, "ACTIVE", mustChangePassword, now, now, now));
        });
    }

    /** 更新角色与状态。 */
    public int updateRoleStatus(long id, String role, String status) throws SQLException {
        return storage.executeWrite(connection ->
                userDao.updateRoleStatus(connection, id, role, status, System.currentTimeMillis()));
    }

    /**
     * P1-6：重命名用户（保留 id 与全部关联；唯一约束冲突抛 SQLException）。
     *
     * @return 实际更新行数
     */
    public int renameUser(long id, String newUsername) throws SQLException {
        return storage.executeWrite(connection ->
                userDao.rename(connection, id, newUsername, System.currentTimeMillis()));
    }

    /** 修改密码；{@code mustChangePassword=false} 清除强制改密标志。 */
    public int updatePassword(long id, String passwordHash, boolean mustChangePassword)
            throws SQLException {
        return storage.executeWrite(connection -> userDao.updatePassword(connection, id,
                passwordHash, mustChangePassword, System.currentTimeMillis()));
    }

    /** 删除用户及其名下全部 Token 与权限覆盖（同一事务内级联）。 */
    public boolean deleteUser(long id) throws SQLException {
        return storage.executeWrite(connection -> {
            tokenDao.deleteByUser(connection, id);
            permissionDao.deleteByUser(connection, id);
            return userDao.delete(connection, id) > 0;
        });
    }

    // ===================== Token =====================

    /** 插入 Token（hash 已由上层计算），返回自增主键。 */
    public long insertToken(long userId, String tokenName, String tokenHash, long expiresAt)
            throws SQLException {
        return storage.executeWrite(connection -> tokenDao.insert(connection,
                new SysTokenRecord(0L, userId, tokenName, tokenHash, "ACTIVE",
                        expiresAt, 0L, System.currentTimeMillis())));
    }

    public List<SysTokenRecord> listTokens(long userId) throws SQLException {
        return storage.executeRead(connection -> tokenDao.listByUser(connection, userId));
    }

    public SysTokenRecord findTokenByHash(String tokenHash) throws SQLException {
        return storage.executeRead(connection -> tokenDao.findByHash(connection, tokenHash));
    }

    public boolean revokeToken(long userId, long tokenId) throws SQLException {
        return storage.executeWrite(connection -> tokenDao.revoke(connection, userId, tokenId)) > 0;
    }

    /** 撤销某用户名下全部有效 Token（改密联动失效）。返回撤销数量。 */
    public int revokeAllTokensByUser(long userId) throws SQLException {
        return storage.executeWrite(connection -> tokenDao.revokeAllByUser(connection, userId));
    }

    public void touchTokenUsed(long tokenId, long nowEpochMs) throws SQLException {
        storage.executeWrite(connection -> tokenDao.touchLastUsed(connection, tokenId, nowEpochMs));
    }

    /**
     * 种子化迁移前未知的口令修改时间（等保 H6）：仅当 {@code last_password_change=0}
     * 时写入 {@code atEpochMs}，幂等且不覆盖已知基准。合规关闭时调用方不应进入本方法
     * （保持 0 的历史状态）。
     *
     * @return 是否实际写入（false=基准已知或行不存在）
     */
    public boolean seedLastPasswordChange(long userId, long atEpochMs) throws SQLException {
        return storage.executeWrite(connection ->
                userDao.seedLastPasswordChange(connection, userId, atEpochMs)) > 0;
    }

    // ===================== 细粒度权限覆盖 =====================

    /** 某用户全部权限覆盖（resource → permission）。 */
    public java.util.Map<String, String> listPermissions(long userId) throws SQLException {
        java.util.Map<String, String> out = new java.util.LinkedHashMap<>();
        for (SysUserPermissionRecord record : storage.executeRead(
                connection -> permissionDao.listByUser(connection, userId))) {
            out.put(record.resource(), record.permission());
        }
        return out;
    }

    /** 某用户权限覆盖明细（审计变更前后用）。 */
    public List<SysUserPermissionRecord> listPermissionRecords(long userId) throws SQLException {
        return storage.executeRead(connection -> permissionDao.listByUser(connection, userId));
    }

    /** 覆盖某用户某资源面权限档位（UPSERT）。 */
    public int upsertPermission(long userId, String resource, String permission)
            throws SQLException {
        return storage.executeWrite(connection -> permissionDao.upsert(connection, userId,
                resource, permission, System.currentTimeMillis()));
    }

    /** 删除某用户某资源面覆盖（回到角色默认）。 */
    public int deletePermission(long userId, String resource) throws SQLException {
        return storage.executeWrite(connection -> permissionDao.delete(connection, userId, resource));
    }
}