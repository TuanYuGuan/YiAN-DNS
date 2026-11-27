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
 * 官方源目录条目（API-Server {@code GET /api/v1/catalog} 响应项）。
 *
 * @param id           源标识（路径参数）
 * @param name         展示名称
 * @param description  描述
 * @param requiredTier 所需层级：FREE / PRO / PREMIUM
 * @param listType     列表类型：BLACK（拦截）/ WHITE（放行）
 * @param ruleCount    当前版本规则数
 * @param version      规则集版本号
 * @param updatedAt    最后更新时间（ISO-8601）
 * @param downloadUrl  受控下载入口绝对 URL（携带 API Key 下载）
 */
public record CatalogSource(String id, String name, String description, String requiredTier,
                            String listType, int ruleCount, String version, String updatedAt,
                            String downloadUrl) {
}