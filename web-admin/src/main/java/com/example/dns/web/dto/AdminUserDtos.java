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

import com.example.dns.storage.SysTokenRecord;
import com.example.dns.storage.SysUserRecord;

/**
 * 用户与 Token 管理接口的请求/响应 DTO 容器（嵌套 record，便于集中维护）。
 * <p>
 * <b>安全红线：</b>{@link UserDto} 绝不包含 password_hash；{@link TokenDto} 绝不包含
 * token_hash；Token 明文只在 {@link TokenCreatedDto#token()} 中返回一次。
 */
public final class AdminUserDtos {

    private AdminUserDtos() {
    }

    /** 新建用户请求；mustChangePassword 未显式指定时默认强制改密（安全默认）。 */
    public record CreateUserRequest(String username, String password, String role,
                                    Boolean mustChangePassword) {

        /** 是否要求该用户首次登录强制改密（null → true）。 */
        public boolean mustChange() {
            return mustChangePassword == null || mustChangePassword;
        }
    }

    /**
     * 编辑用户请求（role/status/username 任一可为空，表示保持不变）。
     * <p>P1-6：{@code username} 为重命名内置管理员（config 权威 adminUsername）专用——
     * 仅 {@code compliance.level2Enabled=true} 时开放；Jackson 对缺省字段给 null，
     * 旧请求体（无 username）完全兼容。</p>
     */
    public record UpdateUserRequest(String role, String status, String username) {

        /** 兼容旧 2 参形态（无改名字段）。 */
        public UpdateUserRequest(String role, String status) {
            this(role, status, null);
        }
    }

    /** 管理员重置用户密码请求。 */
    public record ResetPasswordRequest(String newPassword) {
    }

    /** 用户视图（不含任何敏感哈希）。 */
    public record UserDto(long id, String username, String role, String status,
                          boolean mustChangePassword, long createdAt, long updatedAt) {

        public static UserDto of(SysUserRecord user) {
            return new UserDto(user.id(), user.username(), user.role(), user.status(),
                    user.mustChangePassword(), user.createdAt(), user.updatedAt());
        }
    }

    /** 生成 Token 请求（expiresAt 可空，空表示永不过期）。 */
    public record CreateTokenRequest(String tokenName, Long expiresAt) {
    }

    /** Token 视图（不含 token_hash，明文不返回）。 */
    public record TokenDto(long id, String tokenName, String status, long expiresAt,
                           long lastUsedAt, long createdAt) {

        public static TokenDto of(SysTokenRecord token) {
            return new TokenDto(token.id(), token.tokenName(), token.status(),
                    token.expiresAt(), token.lastUsedAt(), token.createdAt());
        }
    }

    /** Token 生成结果：明文仅在本次响应中出现一次。 */
    public record TokenCreatedDto(long id, String tokenName, String token, long expiresAt,
                                  long createdAt) {

        public static TokenCreatedDto of(com.example.dns.web.auth.UserService.TokenIssued issued) {
            return new TokenCreatedDto(issued.id(), issued.tokenName(), issued.token(),
                    issued.expiresAt(), issued.createdAt());
        }
    }
}