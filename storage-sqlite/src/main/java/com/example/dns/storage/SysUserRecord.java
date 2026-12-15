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

/**
 * 多用户体系账户记录（{@code sys_users} 表一行）。
 *
 * @param id                  自增主键
 * @param username            用户名（唯一）
 * @param passwordHash        PBKDF2 哈希（pbkdf2$iter$salt$hash），绝不明文
 * @param role                角色：SUPER_ADMIN / ADMIN / VIEWER
 * @param status              状态：ACTIVE / DISABLED
 * @param mustChangePassword  是否需要强制修改密码（初始默认管理员为 true）
 * @param createdAt           创建时间（epoch 毫秒）
 * @param updatedAt           更新时间（epoch 毫秒）
 */
public record SysUserRecord(long id, String username, String passwordHash, String role,
                            String status, boolean mustChangePassword,
                            long createdAt, long updatedAt) {

    /** 账户是否可登录（仅 ACTIVE）。 */
    public boolean active() {
        return "ACTIVE".equalsIgnoreCase(status);
    }
}