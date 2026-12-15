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
 * 用户细粒度权限覆盖记录（{@code sys_user_permissions} 表一行）。
 * <p>
 * {@code resource} 为资源面键（zone/rules/config/...），{@code permission} 为档位
 * （READ/WRITE/EXECUTE）。未配置的资源面由角色默认权限回退（判定顺序：用户自定义 &gt; 角色默认）。
 *
 * @param id         自增主键
 * @param userId     所属用户 id
 * @param resource   资源面键
 * @param permission 权限档位
 * @param updatedAt  更新时间（epoch 毫秒）
 */
public record SysUserPermissionRecord(long id, long userId, String resource, String permission,
                                      long updatedAt) {
}