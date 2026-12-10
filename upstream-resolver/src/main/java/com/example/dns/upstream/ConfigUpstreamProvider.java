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

package com.example.dns.upstream;

import com.example.dns.plugin.DnsUpstreamProvider;
import com.example.dns.plugin.PluginContext;
import com.example.dns.plugin.UpstreamServer;

import java.util.List;

/**
 * DnsUpstreamProvider 接口实现：把 UpstreamConfig 暴露为 plugin-api 视图，
 * 供管理面/插件读取当前上游列表；协议枚举在 plugin-api 与 upstream-resolver 间映射。
 */
public final class ConfigUpstreamProvider implements DnsUpstreamProvider {

    public static final String NAME = "config-upstream-provider";

    private final UpstreamConfig config;

    public ConfigUpstreamProvider(UpstreamConfig config) {
        this.config = config;
    }

    public UpstreamConfig config() {
        return config;
    }

    @Override
    public List<UpstreamServer> upstreams() {
        return config.endpoints().stream()
                .map(ep -> new UpstreamServer(ep.address(), ep.port(), mapProtocol(ep.protocol())))
                .toList();
    }

    private com.example.dns.plugin.UpstreamProtocol mapProtocol(UpstreamProtocol protocol) {
        return switch (protocol) {
            case UDP -> com.example.dns.plugin.UpstreamProtocol.UDP;
            case TCP -> com.example.dns.plugin.UpstreamProtocol.TCP;
            case DOT -> com.example.dns.plugin.UpstreamProtocol.DOT;
            case DOH -> com.example.dns.plugin.UpstreamProtocol.DOH;
            case YIANLINK -> com.example.dns.plugin.UpstreamProtocol.YIANLINK;

        };
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getVersion() {
        return "0.1.0";
    }

    @Override
    public String getDescription() {
        return "基于 UpstreamConfig 的上游服务器列表提供者（UDP/TCP/DoT/DoH/YiAN-Link）";
    }

    @Override
    public void start(PluginContext context) {
    }

    @Override
    public void stop() {
    }
}