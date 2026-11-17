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
        ConfigNode server = tree.node("server");
        ConfigNode tls = server.node("tls");
        DnsConfig.TlsConfig tlsConfig = new DnsConfig.TlsConfig(
                tls.getString("certFile", defaults.server().tls().certFile()),
                tls.getString("keyFile", defaults.server().tls().keyFile()),
                tls.getString("minVersion", defaults.server().tls().minVersion()),
                tls.getBoolean("legacyRsaCompat", defaults.server().tls().legacyRsaCompat()));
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
                server.getBoolean("udpEnabled", defaults.server().udpEnabled()));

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
                    upstreams.add(new DnsConfig.UpstreamEntry(
                            String.valueOf(address),
                            map.get("protocol") == null ? "UDP" : String.valueOf(map.get("protocol"))));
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
                mapClients(filter));

        ConfigNode cache = tree.node("cache");
        DnsConfig.CacheConfig cacheConfig = new DnsConfig.CacheConfig(
                cache.getBoolean("enabled", defaults.cache().enabled()),
                cache.getInt("maxEntries", defaults.cache().maxEntries()),
                cache.getLong("defaultTtlSeconds", defaults.cache().defaultTtlSeconds()),
                cache.getLong("negativeTtlSeconds", defaults.cache().negativeTtlSeconds()),
                cache.getLong("minTtlSeconds", defaults.cache().minTtlSeconds()),
                cache.getLong("maxTtlSeconds", defaults.cache().maxTtlSeconds()));

        ConfigNode logging = tree.node("logging");
        int retentionHours = resolveRetentionHours(logging, defaults.logging().retentionHours());
        DnsConfig.LoggingConfig loggingConfig = new DnsConfig.LoggingConfig(
                logging.getBoolean("queryLogEnabled", defaults.logging().queryLogEnabled()),
                normalizeQueryLogPath(logging.getString("queryLogPath", defaults.logging().queryLogPath())),
                retentionHours,
                logging.getString("level", defaults.logging().level()),
                logging.getInt("maxEntries", defaults.logging().maxEntries()),
                logging.getInt("bufferSize", defaults.logging().bufferSize()),
                logging.getString("storageType", defaults.logging().storageType()),
                logging.getInt("statsRetentionHours", defaults.logging().statsRetentionHours()));

        ConfigNode storage = tree.node("storage");
        DnsConfig.StorageConfig storageConfig = new DnsConfig.StorageConfig(
                storage.getString("dataDir", defaults.storage().dataDir()));

        ConfigNode web = tree.node("web");
        DnsConfig.WebConfig webConfig = new DnsConfig.WebConfig(
                web.getBoolean("enabled", defaults.web().enabled()),
                web.getString("bindAddress", defaults.web().bindAddress()),
                web.getInt("port", defaults.web().port()),
                web.getString("adminUsername", defaults.web().adminUsername()),
                web.getString("adminPassword", defaults.web().adminPassword()));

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

        return new DnsConfig(serverConfig, storageConfig, upstreams, upstreamPolicy, filterConfig,
                cacheConfig, loggingConfig, webConfig, yianLinkConfig, pluginSection, domainRouting);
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

    /**
     * 兼容旧配置 retentionDays（自动换算为小时写入内存模型）。
     * merged 树中 retentionDays 只可能来自用户源（默认 toTree 仅输出 retentionHours），
     * 故优先检测 retentionDays，避免 merge 进来的默认 retentionHours 覆盖旧配置。
     */
    private static int resolveRetentionHours(ConfigNode logging, int defaultHours) {
        if (logging.has("retentionDays")) {
            return Math.max(1, logging.getInt("retentionDays", 7)) * 24;
        }
        return logging.getInt("retentionHours", defaultHours);
    }

    /** 兼容旧默认路径 data/querylog：以 data/ 开头的相对路径剥前缀后相对 storage.dataDir 解析。 */
    private static String normalizeQueryLogPath(String path) {
        if (path == null || path.isBlank()) {
            return "querylog";
        }
        String trimmed = path.trim();
        if (trimmed.startsWith("data/") || trimmed.equals("data")) {
            String stripped = trimmed.substring("data".length());
            stripped = stripped.startsWith("/") ? stripped.substring(1) : stripped;
            return stripped.isEmpty() ? "querylog" : stripped;
        }
        return trimmed;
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