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
 * 修改解析记录请求（仅允许改 TTL 与值；name/type 只用于定位原记录，禁止修改）。
 *
 * @param name          相对主机名（定位用，与 {@code @}、{@code www} 等原记录一致）
 * @param type          记录类型（定位用，A/AAAA/CNAME/PTR/TXT/MX）
 * @param ttl           新 TTL；null 时沿用默认 300
 * @param value         新记录值（IPv4/IPv6/目标域名/TXT 文本/MX 的 “优先级 域名”）
 * @param previousValue 被编辑行的原值（多值同名同类型记录时精确锁定目标条目；
 *                      缺省时按 owner+type 唯一定位，存在多条则拒绝并提示补充）
 */
public record ZoneRecordUpdateRequest(String name, String type, Integer ttl,
                                      String value, String previousValue) {
}