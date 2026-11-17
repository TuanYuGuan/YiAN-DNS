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

import java.util.Map;

/**
 * GET /api/connections 响应：各传输协议活跃连接数快照。
 * yianLinkConnections 为 YiANLink 私有传输的独立计数字段；
 * totalActive 已合并全部协议（含 YIANLINK）。
 */
public record ConnectionsDto(
        Map<String, Long> active,
        long totalActive,
        long yianLinkConnections
) {
    public ConnectionsDto {
        active = active == null ? Map.of() : Map.copyOf(active);
    }
}