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
 * {@code sys_tokens} 表 DAO（纯 JDBC）。所有访问均以 token_hash 为唯一检索键，
 * 明文 Token 永不落库。
 */
public final class SysTokenDao {

    private static final String COLUMNS =
            "id, user_id, token_name, token_hash, status, expires_at, last_used_at, created_at";

    SysTokenDao() {
    }

    /** 插入 Token，返回自增主键。 */
    public long insert(Connection connection, SysTokenRecord token) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO sys_tokens (user_id, token_name, token_hash, status,"
                        + " expires_at, last_used_at, created_at) VALUES (?,?,?,?,?,?,?)",
                PreparedStatement.RETURN_GENERATED_KEYS)) {
            ps.setLong(1, token.userId());
            ps.setString(2, token.tokenName());
            ps.setString(3, token.tokenHash());
            ps.setString(4, token.status());
            ps.setLong(5, token.expiresAt());
            ps.setLong(6, token.lastUsedAt());
            ps.setLong(7, token.createdAt());
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                return keys.next() ? keys.getLong(1) : -1L;
            }
        }
    }

    /** 某用户的全部 Token（按创建时间倒序）。 */
    public List<SysTokenRecord> listByUser(Connection connection, long userId) throws SQLException {
        List<SysTokenRecord> result = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + COLUMNS + " FROM sys_tokens WHERE user_id = ?"
                        + " ORDER BY created_at DESC, id DESC")) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(read(rs));
                }
            }
        }
        return result;
    }

    /** 按 Token 哈希查询（唯一索引命中）；不存在返回 null。 */
    public SysTokenRecord findByHash(Connection connection, String tokenHash) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + COLUMNS + " FROM sys_tokens WHERE token_hash = ?")) {
            ps.setString(1, tokenHash);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? read(rs) : null;
            }
        }
    }

    /** 撤销某用户名下的指定 Token（状态置 REVOKED）；返回受影响行数。 */
    public int revoke(Connection connection, long userId, long tokenId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE sys_tokens SET status = 'REVOKED'"
                        + " WHERE id = ? AND user_id = ? AND status <> 'REVOKED'")) {
            ps.setLong(1, tokenId);
            ps.setLong(2, userId);
            return ps.executeUpdate();
        }
    }

    /** 撤销某用户名下全部有效 Token（改密联动失效）。返回受影响行数。 */
    public int revokeAllByUser(Connection connection, long userId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE sys_tokens SET status = 'REVOKED'"
                        + " WHERE user_id = ? AND status <> 'REVOKED'")) {
            ps.setLong(1, userId);
            return ps.executeUpdate();
        }
    }

    /** 更新最后使用时间（鉴权命中时调用，节流由上层控制）。 */
    public int touchLastUsed(Connection connection, long tokenId, long nowEpochMs)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE sys_tokens SET last_used_at = ? WHERE id = ?")) {
            ps.setLong(1, nowEpochMs);
            ps.setLong(2, tokenId);
            return ps.executeUpdate();
        }
    }

    /** 删除某用户全部 Token（删除用户时级联清理）。 */
    public int deleteByUser(Connection connection, long userId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM sys_tokens WHERE user_id = ?")) {
            ps.setLong(1, userId);
            return ps.executeUpdate();
        }
    }

    private static SysTokenRecord read(ResultSet rs) throws SQLException {
        return new SysTokenRecord(
                rs.getLong("id"),
                rs.getLong("user_id"),
                rs.getString("token_name"),
                rs.getString("token_hash"),
                rs.getString("status"),
                rs.getLong("expires_at"),
                rs.getLong("last_used_at"),
                rs.getLong("created_at"));
    }
}