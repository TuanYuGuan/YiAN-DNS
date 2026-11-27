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

package com.example.dns.web.license;

/**
 * 授权信息（API-Server {@code GET /api/v1/license} 响应）。
 *
 * @param username    授权用户名（API-Server 下发）
 * @param tier        权限层级：FREE / PRO / PREMIUM
 * @param startAtMs   授权开始时间（epoch 毫秒，{@code null} = 未知）
 * @param expiresAtMs 授权到期时间（epoch 毫秒，{@code null} = 永久）
 * @param status      状态（当前恒为 ACTIVE；无效/过期在鉴权层即 401）
 */
public record LicenseInfo(String username, String tier, Long startAtMs,
                          Long expiresAtMs, String status) {
}