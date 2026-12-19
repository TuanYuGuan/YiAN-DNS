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

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * {@code sys_users} 表 DAO（纯 JDBC，单连接串行访问，由 {@link SqliteStorage} 加锁）。
 */
public final class SysUserDao {

    private static final String COLUMNS =
            "id, username, password_hash, role, status, must_change_password,"
                    + " created_at, updated_at, last_password_change";

    SysUserDao() {
    }

    /** 按用户名查询（唯一索引命中）；不存在返回 null。 */
    public SysUserRecord findByUsername(Connection connection, String username) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + COLUMNS + " FROM sys_users WHERE username = ?")) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? read(rs) : null;
            }
        }
    }

    /** 按主键查询；不存在返回 null。 */
    public SysUserRecord findById(Connection connection, long id) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + COLUMNS + " FROM sys_users WHERE id = ?")) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? read(rs) : null;
            }
        }
    }

    /** 全量用户列表（按 id 升序）。 */
    public List<SysUserRecord> list(Connection connection) throws SQLException {
        List<SysUserRecord> result = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + COLUMNS + " FROM sys_users ORDER BY id ASC");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                result.add(read(rs));
            }
        }
        return result;
    }

    /** 插入用户，返回自增主键。 */
    public long insert(Connection connection, SysUserRecord user) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO sys_users (username, password_hash, role, status,"
                        + " must_change_password, created_at, updated_at, last_password_change)"
                        + " VALUES (?,?,?,?,?,?,?,?)",
                PreparedStatement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, user.username());
            ps.setString(2, user.passwordHash());
            ps.setString(3, user.role());
            ps.setString(4, user.status());
            ps.setInt(5, user.mustChangePassword() ? 1 : 0);
            ps.setLong(6, user.createdAt());
            ps.setLong(7, user.updatedAt());
            ps.setLong(8, user.lastPasswordChange());
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                return keys.next() ? keys.getLong(1) : -1L;
            }
        }
    }

    /** 更新角色与状态（管理端编辑用户）。 */
    public int updateRoleStatus(Connection connection, long id, String role, String status,
                                long updatedAt) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE sys_users SET role = ?, status = ?, updated_at = ? WHERE id = ?")) {
            ps.setString(1, role);
            ps.setString(2, status);
            ps.setLong(3, updatedAt);
            ps.setLong(4, id);
            return ps.executeUpdate();
        }
    }

    /**
     * P1-6：重命名用户——仅改 username 列，保留 id 与全部关联（permissions/tokens/
     * 审计归属按 userId 不断裂；历史 audit_logs.username 为文本快照不改写）。
     * 唯一约束冲突抛 SQLException（调用方映射 400/409）。
     */
    public int rename(Connection connection, long id, String newUsername, long updatedAt)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE sys_users SET username = ?, updated_at = ? WHERE id = ?")) {
            ps.setString(1, newUsername);
            ps.setLong(2, updatedAt);
            ps.setLong(3, id);
            return ps.executeUpdate();
        }
    }

    /** 更新密码哈希并清除强制改密标志；同时刷新口令修改时间（等保 90 天过期基准）。 */
    public int updatePassword(Connection connection, long id, String passwordHash,
                              boolean mustChangePassword, long updatedAt) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE sys_users SET password_hash = ?, must_change_password = ?,"
                        + " updated_at = ?, last_password_change = ? WHERE id = ?")) {
            ps.setString(1, passwordHash);
            ps.setInt(2, mustChangePassword ? 1 : 0);
            ps.setLong(3, updatedAt);
            ps.setLong(4, updatedAt);
            ps.setLong(5, id);
            return ps.executeUpdate();
        }
    }

    /** 删除用户。 */
    public int delete(Connection connection, long id) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM sys_users WHERE id = ?")) {
            ps.setLong(1, id);
            return ps.executeUpdate();
        }
    }

    /**
     * 种子化迁移前未知的口令修改时间（等保 H6：{@code last_password_change=0} 的用户
     * 在首次登录成功瞬间写入当前时间，此后按 90 天过期计时）。
     * <p>条件写入（{@code WHERE last_password_change = 0}）保证幂等：已知基准的行永不被覆盖，
     * 每用户一生最多命中一次。</p>
     *
     * @return 实际更新行数（0=基准已知或行不存在）
     */
    public int seedLastPasswordChange(Connection connection, long id, long atEpochMs)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE sys_users SET last_password_change = ?, updated_at = ?"
                        + " WHERE id = ? AND last_password_change = 0")) {
            ps.setLong(1, atEpochMs);
            ps.setLong(2, atEpochMs);
            ps.setLong(3, id);
            return ps.executeUpdate();
        }
    }

    /** 用户总数。 */
    public long count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT COUNT(*) FROM sys_users");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }

    private static SysUserRecord read(ResultSet rs) throws SQLException {
        return new SysUserRecord(
                rs.getLong("id"),
                rs.getString("username"),
                rs.getString("password_hash"),
                rs.getString("role"),
                rs.getString("status"),
                rs.getInt("must_change_password") != 0,
                rs.getLong("created_at"),
                rs.getLong("updated_at"),
                rs.getLong("last_password_change"));
    }
}