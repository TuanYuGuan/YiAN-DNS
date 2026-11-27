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
 * 添加解析记录请求。
 *
 * @param name  相对主机名（{@code @}、{@code www}、{@code *.wild}）
 * @param type  记录类型（A/AAAA/CNAME/PTR）
 * @param ttl   TTL；null 时默认 300
 * @param value 记录值（IPv4/IPv6/目标域名）
 */
public record ZoneRecordCreateRequest(String name, String type, Integer ttl, String value) {
}