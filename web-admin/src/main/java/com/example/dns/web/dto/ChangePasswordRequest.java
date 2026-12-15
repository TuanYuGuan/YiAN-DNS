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
 * 修改密码请求：旧密码 + 新密码 + 确认新密码 + 是否失效其他会话/Token。
 * <p>
 * {@code confirmNewPassword} 为纵深校验（传入时后端强制与新密码一致，旧客户端可不传）；
 * {@code invalidateOtherSessions} 缺省视为 true（安全默认，当前会话保持）。
 */
public record ChangePasswordRequest(String oldPassword, String newPassword,
                                    String confirmNewPassword,
                                    Boolean invalidateOtherSessions) {

    /** 兼容旧两字段请求（无确认字段、无失效开关）。 */
    public ChangePasswordRequest(String oldPassword, String newPassword) {
        this(oldPassword, newPassword, null, null);
    }

    /** 是否失效该用户其他会话/Token（null 视为 true，默认安全）。 */
    public boolean invalidateOthers() {
        return invalidateOtherSessions == null || invalidateOtherSessions;
    }
}