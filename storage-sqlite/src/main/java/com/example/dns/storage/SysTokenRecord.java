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
 * API Token 记录（{@code sys_tokens} 表一行）。
 * <p>
 * <b>安全红线：</b>{@link #tokenHash} 为 Token 明文的 SHA-256 哈希，数据库绝不明文存储；
 * Token 明文只在生成时返回一次给调用方。
 *
 * @param id         自增主键
 * @param userId     所属用户 id
 * @param tokenName  Token 名称（人类可读标识）
 * @param tokenHash  Token SHA-256 哈希（唯一）
 * @param status     状态：ACTIVE / REVOKED
 * @param expiresAt  过期时间（epoch 毫秒；0 表示永不过期）
 * @param lastUsedAt 最后使用时间（epoch 毫秒；0 表示从未使用）
 * @param createdAt  创建时间（epoch 毫秒）
 */
public record SysTokenRecord(long id, long userId, String tokenName, String tokenHash,
                             String status, long expiresAt, long lastUsedAt, long createdAt) {

    /** Token 是否仍可用于鉴权（ACTIVE 且未过期）。 */
    public boolean usable(long nowEpochMs) {
        return "ACTIVE".equalsIgnoreCase(status) && (expiresAt <= 0 || expiresAt > nowEpochMs);
    }
}