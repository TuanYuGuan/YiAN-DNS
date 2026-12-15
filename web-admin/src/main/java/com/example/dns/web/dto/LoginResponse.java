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

package com.example.dns.web.dto;

/**
 * 登录响应：多用户体系下附带角色与是否需要强制改密。
 * 保留三参构造器以兼容旧调用（默认 SUPER_ADMIN、无需改密）。
 */
public record LoginResponse(String token, String username, long expiresAtEpochMs,
                            String role, boolean passwordChangeRequired) {

    public LoginResponse(String token, String username, long expiresAtEpochMs) {
        this(token, username, expiresAtEpochMs, "SUPER_ADMIN", false);
    }
}