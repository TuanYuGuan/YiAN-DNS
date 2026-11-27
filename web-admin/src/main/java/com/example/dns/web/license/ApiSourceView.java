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
 * 源拦截列表行视图（目录元数据 + 本地加载状态）。
 *
 * @param id          源标识
 * @param name        名称
 * @param listType    列表类型（BLACK / WHITE）
 * @param ruleCount   规则数（已加载时为解析结果数，未加载时为目录声明数）
 * @param version     规则集版本
 * @param updatedAt   最后更新时间（ISO-8601）
 * @param enabled     开关状态（是否已启用并加载）
 * @param loadedStatus 当前状态：LOADED（已加载）/ NOT_LOADED（未加载）/ ERROR（加载失败）
 * @param lastError   最近一次加载失败原因（无失败为空串）
 */
public record ApiSourceView(String id, String name, String listType, int ruleCount,
                            String version, String updatedAt, boolean enabled,
                            String loadedStatus, String lastError) {
}