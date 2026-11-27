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
 * 单条 Zone 记录（相对 zone origin 的主机名）。
 *
 * @param name  相对主机名：{@code @} 表示 apex，{@code www}、{@code *.wild} 等
 * @param type  记录类型（A/AAAA/CNAME/PTR/TXT/...）
 * @param ttl   TTL（秒）
 * @param value rdata 文本
 */
public record ZoneRecordDto(String name, String type, int ttl, String value) {
}