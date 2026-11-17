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

import com.example.dns.plugin.DnsPlugin;

import java.util.List;

/**
 * GET /api/plugins 响应：ServiceLoader 装载的插件元信息列表。
 */
public record PluginListResponse(int count, List<PluginDto> plugins) {

    public PluginListResponse {
        plugins = plugins == null ? List.of() : List.copyOf(plugins);
    }

    public record PluginDto(String name, String version, String description) {

        public static PluginDto from(DnsPlugin plugin) {
            return new PluginDto(plugin.getName(), plugin.getVersion(), plugin.getDescription());
        }
    }
}