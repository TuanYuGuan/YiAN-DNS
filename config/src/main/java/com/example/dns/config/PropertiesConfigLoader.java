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

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

public final class PropertiesConfigLoader implements ConfigLoader {

    private final Path propertiesFile;

    public PropertiesConfigLoader(Path propertiesFile) {
        this.propertiesFile = propertiesFile;
    }

    @Override
    public DnsConfig load() throws IOException {
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(propertiesFile)) {
            props.load(in);
        }
        var server = new DnsConfig.ServerConfig(
                props.getProperty("server.bindAddress", "0.0.0.0"),
                Integer.parseInt(props.getProperty("server.udpPort", "53")),
                Integer.parseInt(props.getProperty("server.tcpPort", "53")),
                0,
                "",
                DnsConfig.TlsConfig.defaults(),
                DnsConfig.DotConfig.defaults(),
                DnsConfig.DohConfig.defaults(),
                DnsConfig.DoqConfig.defaults(),
                true,
                Boolean.parseBoolean(props.getProperty("server.ipv6Enabled", "false")));
        List<DnsConfig.UpstreamEntry> upstreams = new ArrayList<>();
        String upstreamsValue = props.getProperty("upstreams", "");
        for (String item : upstreamsValue.split(",")) {
            String trimmed = item.trim();
            if (!trimmed.isEmpty()) {
                upstreams.add(new DnsConfig.UpstreamEntry(trimmed, "UDP"));
            }
        }
        var cache = new DnsConfig.CacheConfig(
                Boolean.parseBoolean(props.getProperty("cache.enabled", "true")),
                Integer.parseInt(props.getProperty("cache.maxEntries", "100000")),
                Long.parseLong(props.getProperty("cache.defaultTtlSeconds", "300")));
        // v1.1.0-Beta3：queryLog.path / queryLog.retentionDays 随 JSONL 通道弃用，
        // 此处静默忽略不再读取（不报错）；解析日志保留时长统一由
        // storage.queryLogRetention（SQLite）控制，properties 源未提供该项时用默认值。
        var logging = new DnsConfig.LoggingConfig(
                Boolean.parseBoolean(props.getProperty("queryLog.enabled", "true")),
                "INFO", 100_000, 8_192,
                DnsConfig.LoggingConfig.DEFAULT_STATS_RETENTION_HOURS);
        var web = new DnsConfig.WebConfig(
                Boolean.parseBoolean(props.getProperty("web.enabled", "true")),
                props.getProperty("web.bindAddress", "127.0.0.1"),
                Integer.parseInt(props.getProperty("web.port", "8080")));
        return new DnsConfig(server, upstreams, List.of(), List.of(), cache, logging, web);
    }
}