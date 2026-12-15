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
 * {@code sys_user_permissions} 表 DAO（纯 JDBC）。每用户每资源面一行（UNIQUE(user_id, resource)）。
 */
public final class SysUserPermissionDao {

    private static final String COLUMNS = "id, user_id, resource, permission, updated_at";

    SysUserPermissionDao() {
    }

    /** 某用户的全部权限覆盖行。 */
    public List<SysUserPermissionRecord> listByUser(Connection connection, long userId)
            throws SQLException {
        List<SysUserPermissionRecord> result = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + COLUMNS + " FROM sys_user_permissions WHERE user_id = ?")) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(read(rs));
                }
            }
        }
        return result;
    }

    /** 插入或更新某用户某资源面的权限档位（UPSERT）。 */
    public int upsert(Connection connection, long userId, String resource, String permission,
                      long updatedAt) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO sys_user_permissions (user_id, resource, permission, updated_at)"
                        + " VALUES (?,?,?,?)"
                        + " ON CONFLICT(user_id, resource)"
                        + " DO UPDATE SET permission = excluded.permission,"
                        + " updated_at = excluded.updated_at")) {
            ps.setLong(1, userId);
            ps.setString(2, resource);
            ps.setString(3, permission);
            ps.setLong(4, updatedAt);
            return ps.executeUpdate();
        }
    }

    /** 删除某用户某资源面的覆盖（回到角色默认）。 */
    public int delete(Connection connection, long userId, String resource) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM sys_user_permissions WHERE user_id = ? AND resource = ?")) {
            ps.setLong(1, userId);
            ps.setString(2, resource);
            return ps.executeUpdate();
        }
    }

    /** 删除某用户全部权限覆盖（删除用户时级联）。 */
    public int deleteByUser(Connection connection, long userId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "DELETE FROM sys_user_permissions WHERE user_id = ?")) {
            ps.setLong(1, userId);
            return ps.executeUpdate();
        }
    }

    private static SysUserPermissionRecord read(ResultSet rs) throws SQLException {
        return new SysUserPermissionRecord(
                rs.getLong("id"),
                rs.getLong("user_id"),
                rs.getString("resource"),
                rs.getString("permission"),
                rs.getLong("updated_at"));
    }
}