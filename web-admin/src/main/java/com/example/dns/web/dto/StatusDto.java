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
 * 服务状态：DNS 监听与 Web 管理端口分离展示，附上游/缓存/日志摘要。
 */
public record StatusDto(
        String status,
        long uptimeSeconds,
        String dnsBindAddress,
        int dnsUdpPort,
        int dnsTcpPort,
        int upstreamCount,
        boolean cacheEnabled,
        int cacheMaxEntries,
        long cacheSize,
        boolean queryLogEnabled,
        String queryLogStorageType,
        boolean webEnabled,
        String webBindAddress,
        int webPort,
        String adminUsername
) {
}