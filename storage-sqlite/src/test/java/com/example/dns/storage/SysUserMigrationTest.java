/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * sys_users.last_password_change 旧库迁移测试：
 * <ol>
 *   <li>旧库（无该列）打开时自动 ALTER 补列，默认 0（迁移前未知）；</li>
 *   <li>补列后既有行可正常读取，不因缺列抛 no such column；</li>
 *   <li>新库建表直接包含该列。</li>
 * </ol>
 */
class SysUserMigrationTest {

    @TempDir
    Path tempDir;

    @Test
    @DisplayName("旧库缺 last_password_change：打开时幂等补列且存量行默认为 0")
    void legacyDatabaseGainsColumn() throws Exception {
        Path db = tempDir.resolve("legacy.db");
        try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + db);
             Statement st = conn.createStatement()) {
            st.execute("CREATE TABLE sys_users ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                    + "username TEXT NOT NULL UNIQUE,"
                    + "password_hash TEXT NOT NULL,"
                    + "role TEXT NOT NULL DEFAULT 'VIEWER',"
                    + "status TEXT NOT NULL DEFAULT 'ACTIVE',"
                    + "must_change_password INTEGER NOT NULL DEFAULT 1,"
                    + "created_at INTEGER NOT NULL,"
                    + "updated_at INTEGER NOT NULL)");
            st.execute("INSERT INTO sys_users (username, password_hash, role, status,"
                    + " must_change_password, created_at, updated_at)"
                    + " VALUES ('legacy','pbkdf2$x$y$z','VIEWER','ACTIVE',0,1,2)");
        }

        try (SqliteStorage storage = SqliteStorage.open(db)) {
            try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + db);
                 Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery(
                         "SELECT last_password_change FROM sys_users WHERE username='legacy'")) {
                assertTrue(rs.next(), "迁移后存量行必须可读");
                assertEquals(0L, rs.getLong(1), "迁移前未知时间必须为 0");
            }
        }
    }

    @Test
    @DisplayName("新库建表直接包含 last_password_change 列")
    void freshDatabaseHasColumn() throws Exception {
        Path db = tempDir.resolve("fresh.db");
        try (SqliteStorage storage = SqliteStorage.open(db);
             Connection conn = DriverManager.getConnection("jdbc:sqlite:" + db);
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("PRAGMA table_info(sys_users)")) {
            boolean found = false;
            while (rs.next()) {
                if ("last_password_change".equalsIgnoreCase(rs.getString("name"))) {
                    found = true;
                }
            }
            assertTrue(found, "新库 sys_users 必须包含 last_password_change 列");
        }
    }
}