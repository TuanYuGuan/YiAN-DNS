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

package com.example.dns.config;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * ConfigNode → DnsConfig 映射：缺失字段回退内置默认值。
 */
final class ConfigMapping {

    private ConfigMapping() {
    }

    static DnsConfig toDnsConfig(ConfigNode tree, DnsConfig defaults) {
        return toDnsConfig(tree, defaults, tree);
    }

    /**
     * @param tree         完整合并树（内置默认 + 用户配置 + 运行时覆盖）
     * @param defaults     内置默认配置
     * @param explicitTree 用户显式配置 + 运行时覆盖层（不含内置默认），
     *                     用于区分 auditLogRetention「未配置」与「显式配置」
     */
    static DnsConfig toDnsConfig(ConfigNode tree, DnsConfig defaults, ConfigNode explicitTree) {
        ConfigNode server = tree.node("server");
        ConfigNode tls = server.node("tls");
        DnsConfig.TlsConfig tlsConfig = new DnsConfig.TlsConfig(
                tls.getString("certFile", defaults.server().tls().certFile()),
                tls.getString("keyFile", defaults.server().tls().keyFile()),
                tls.getString("minVersion", defaults.server().tls().minVersion()));
        ConfigNode dot = server.node("dot");
        DnsConfig.DotConfig dotConfig = new DnsConfig.DotConfig(
                dot.getBoolean("enabled", defaults.server().dot().enabled()),
                dot.getInt("port", defaults.server().dot().port()));
        ConfigNode doh = server.node("doh");
        DnsConfig.DohConfig dohConfig = new DnsConfig.DohConfig(
                doh.getBoolean("enabled", defaults.server().doh().enabled()),
                doh.getInt("port", defaults.server().doh().port()),
                doh.getString("path", defaults.server().doh().path()));
        ConfigNode doq = server.node("doq");
        DnsConfig.DoqConfig doqConfig = new DnsConfig.DoqConfig(
                doq.getBoolean("enabled", defaults.server().doq().enabled()),
                doq.getInt("port", defaults.server().doq().port()));
        DnsConfig.ServerConfig serverConfig = new DnsConfig.ServerConfig(
                server.getString("bindAddress", defaults.server().bindAddress()),
                server.getInt("udpPort", defaults.server().udpPort()),
                server.getInt("tcpPort", defaults.server().tcpPort()),
                server.getInt("threads", defaults.server().threads()),
                server.getString("hostname", defaults.server().hostname()),
                tlsConfig, dotConfig, dohConfig, doqConfig,
                server.getBoolean("udpEnabled", defaults.server().udpEnabled()),
                server.getBoolean("ipv6Enabled", defaults.server().ipv6Enabled()),
                server.getBoolean("recursionEnabled", defaults.server().recursionEnabled()),
                server.getInt("maxRequestTime", defaults.server().maxRequestTime()),
                server.has("allowRecursion")
                        ? server.getStringList("allowRecursion")
                        : defaults.server().allowRecursion());

        List<DnsConfig.UpstreamEntry> upstreams = new ArrayList<>();
        if (!tree.has("upstreams")) {
            upstreams.addAll(defaults.upstreams());
        } else {
            for (Object item : tree.getList("upstreams")) {
                if (item instanceof Map<?, ?> map) {
                    Object address = map.get("address");
                    if (address == null) {
                        continue;
                    }
                    if (map.containsKey("weight")) {
                        System.err.println("[WARN] 上游手动权重已废弃，该字段将被忽略: " + address);
                    }
                    Object psk = map.get("psk");
                    upstreams.add(new DnsConfig.UpstreamEntry(
                            String.valueOf(address),
                            map.get("protocol") == null ? "UDP" : String.valueOf(map.get("protocol")),
                            psk == null ? null : String.valueOf(psk)));
                } else if (item != null) {
                    upstreams.add(new DnsConfig.UpstreamEntry(String.valueOf(item), "UDP"));
                }
            }
        }

        ConfigNode upstreamNode = tree.node("upstream");
        UpstreamPolicy upstreamPolicy = new UpstreamPolicy(
                upstreamNode.getString("strategy", defaults.upstream().strategy()),
                upstreamNode.getBoolean("resetStateOnUpdate",
                        defaults.upstream().resetStateOnUpdate()));

        ConfigNode filter = tree.node("filter");
        DnsConfig.FilterConfig filterConfig = new DnsConfig.FilterConfig(
                filter.has("blocklists") ? filter.getStringList("blocklists")
                        : defaults.filter().blocklistPaths(),
                filter.has("allowlists") ? filter.getStringList("allowlists")
                        : defaults.filter().allowlistPaths(),
                filter.has("rewrites") ? filter.getStringList("rewrites")
                        : defaults.filter().rewritePaths(),
                mapClients(filter),
                filter.getBoolean("aiDgaEnabled", defaults.filter().aiDgaEnabled()),
                filter.getDouble("aiDgaThreshold", defaults.filter().aiDgaThreshold()),
                filter.getString("aiModelVersion", defaults.filter().aiModelVersion()),
                filter.getBoolean("aiReportEnabled", defaults.filter().aiReportEnabled()),
                AiDgaMode.parse(filter.getString("aiDgaMode", ""),
                        defaults.filter().aiDgaMode()));

        ConfigNode cache = tree.node("cache");
        DnsConfig.CacheConfig cacheConfig = new DnsConfig.CacheConfig(
                cache.getBoolean("enabled", defaults.cache().enabled()),
                cache.getInt("maxEntries", defaults.cache().maxEntries()),
                cache.getLong("defaultTtlSeconds", defaults.cache().defaultTtlSeconds()),
                cache.getLong("negativeTtlSeconds", defaults.cache().negativeTtlSeconds()),
                cache.getLong("minTtlSeconds", defaults.cache().minTtlSeconds()),
                cache.getLong("maxTtlSeconds", defaults.cache().maxTtlSeconds()));

        ConfigNode logging = tree.node("logging");
        // v1.1.0-Beta3：JSONL 通道移除后不再读取 logging.queryLogPath /
        // logging.storageType / logging.retentionHours / logging.retentionDays——
        // 残留字段静默忽略（不报错），存在性检测供启动弃用提示，
        // 见 DnsConfigManager#deprecatedLoggingKeys；保留时长统一由
        // storage.queryLogRetention（SQLite）控制。
        DnsConfig.LoggingConfig loggingConfig = new DnsConfig.LoggingConfig(
                logging.getBoolean("queryLogEnabled", defaults.logging().queryLogEnabled()),
                logging.getString("level", defaults.logging().level()),
                logging.getInt("maxEntries", defaults.logging().maxEntries()),
                logging.getInt("bufferSize", defaults.logging().bufferSize()),
                logging.getInt("statsRetentionHours", defaults.logging().statsRetentionHours()),
                logging.getString("auditSyslogHost", defaults.logging().auditSyslogHost()),
                logging.getInt("auditSyslogPort", defaults.logging().auditSyslogPort()));

        ConfigNode storage = tree.node("storage");
        ConfigNode explicitStorage = explicitTree == null
                ? ConfigNode.empty() : explicitTree.node("storage");
        // 仅当用户/运行时显式写了 queryLogRetention/auditLogRetention 才进入「显式校验」分支；
        // 未配置时传 null，由 DnsConfig 构造器按合规开关注入 180d（开启）或保留 7d/90d（关闭）。
        String queryLogRetention = explicitStorage.has("queryLogRetention")
                ? storage.getString("queryLogRetention", null)
                : (defaults.storage().queryLogRetentionConfigured()
                        ? defaults.storage().queryLogRetention() : null);
        String auditLogRetention = explicitStorage.has("auditLogRetention")
                ? storage.getString("auditLogRetention", null)
                : (defaults.storage().auditLogRetentionConfigured()
                        ? defaults.storage().auditLogRetention() : null);
        DnsConfig.StorageConfig storageConfig = new DnsConfig.StorageConfig(
                storage.getString("dataDir", defaults.storage().dataDir()),
                storage.getString("statisticsRetention", defaults.storage().statisticsRetention()),
                queryLogRetention,
                auditLogRetention);

        ConfigNode web = tree.node("web");
        DnsConfig.WebConfig webConfig = new DnsConfig.WebConfig(
                web.getBoolean("enabled", defaults.web().enabled()),
                web.getString("bindAddress", defaults.web().bindAddress()),
                web.getInt("port", defaults.web().port()),
                web.getString("adminUsername", defaults.web().adminUsername()),
                web.getString("adminPassword", defaults.web().adminPassword()),
new DnsConfig.WebTlsConfig(
                        web.node("tls").getString("certFile",
                                defaults.web().tls().certFile()),
                        web.node("tls").getString("keyFile",
                                defaults.web().tls().keyFile()),
                        web.node("tls").getBoolean("hstsEnabled",
                                defaults.web().tls().hstsEnabled()),
                        web.node("tls").getBoolean("terminatedByProxy",
                                defaults.web().tls().terminatedByProxy()),
                        web.node("tls").has("trustedProxies")
                                ? web.node("tls").getStringList("trustedProxies")
                                : defaults.web().tls().trustedProxies()));

        ConfigNode yianLink = tree.node("yianlink");
        YiANLinkConfig yianLinkConfig = new YiANLinkConfig(
                yianLink.getBoolean("enabled", defaults.yianlink().enabled()),
                yianLink.getInt("port", defaults.yianlink().port()),
                yianLink.getString("psk", defaults.yianlink().psk()));

        List<DnsConfig.DomainRoutingEntry> domainRouting = mapDomainRouting(tree);

        Object plugins = tree.topLevel("plugins");
        Map<String, Object> pluginSection;
        if (plugins instanceof Map<?, ?> map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> typed = (Map<String, Object>) map;
            pluginSection = Map.copyOf(typed);
        } else {
            pluginSection = defaults.plugins();
        }

        ConfigNode compliance = tree.node("compliance");
        DnsConfig.ComplianceConfig complianceConfig = new DnsConfig.ComplianceConfig(
                compliance.getBoolean("level2Enabled",
                        defaults.compliance().level2Enabled()));

        return new DnsConfig(serverConfig, storageConfig, upstreams, upstreamPolicy, filterConfig,
                cacheConfig, loggingConfig, webConfig, yianLinkConfig, pluginSection, domainRouting,
                complianceConfig);
    }

    /**
     * domainRouting 段映射：列表整体替换语义（缺失或空列表 = 无分流规则）。
     * 条目须为 { domainPattern, upstreamAddress[, timeoutMs] } 映射，非法条目跳过。
     */
    private static List<DnsConfig.DomainRoutingEntry> mapDomainRouting(ConfigNode tree) {
        List<DnsConfig.DomainRoutingEntry> routing = new ArrayList<>();
        if (!tree.has("domainRouting")) {
            return routing;
        }
        for (Object item : tree.getList("domainRouting")) {
            if (!(item instanceof Map<?, ?> map)) {
                continue;
            }
            Object pattern = map.get("domainPattern");
            Object address = map.get("upstreamAddress");
            if (pattern == null || address == null) {
                continue;
            }
            routing.add(new DnsConfig.DomainRoutingEntry(
                    String.valueOf(pattern),
                    String.valueOf(address),
                    readTimeoutMs(map.get("timeoutMs"))));
        }
        return routing;
    }

    /** 宽容解析 timeoutMs：数字直接取值，字符串数字转换，非法/缺失回退 0（默认超时）。 */
    private static long readTimeoutMs(Object raw) {
        if (raw instanceof Number number) {
            return number.longValue();
        }
        if (raw != null) {
            try {
                return Long.parseLong(String.valueOf(raw).trim());
            } catch (NumberFormatException ignored) {
                // 非法值回退默认超时，由校验器之外的执行层兜底
            }
        }
        return 0;
    }


    private static List<DnsConfig.ClientRules> mapClients(ConfigNode filter) {
        List<DnsConfig.ClientRules> clients = new ArrayList<>();
        for (Object item : filter.getList("clients")) {
            if (!(item instanceof Map<?, ?> map)) {
                continue;
            }
            Object client = map.get("client");
            if (client == null) {
                continue;
            }
            List<String> blocklists = new ArrayList<>();
            if (map.get("blocklists") instanceof List<?> list) {
                for (Object p : list) {
                    if (p != null) {
                        blocklists.add(String.valueOf(p));
                    }
                }
            }
            List<String> allowlists = new ArrayList<>();
            if (map.get("allowlists") instanceof List<?> list) {
                for (Object p : list) {
                    if (p != null) {
                        allowlists.add(String.valueOf(p));
                    }
                }
            }
            clients.add(new DnsConfig.ClientRules(String.valueOf(client), blocklists, allowlists));
        }
        return clients;
    }

    }