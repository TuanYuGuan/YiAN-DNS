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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * 全局配置契约：server / storage / upstreams / filter / cache / logging / web / plugins。
 * 每个子模型自带默认值与轻校验；启动级强校验由 ConfigValidator 统一执行。
 */
public record DnsConfig(
        ServerConfig server,
        StorageConfig storage,
        List<UpstreamEntry> upstreams,
        UpstreamPolicy upstream,
        FilterConfig filter,
        CacheConfig cache,
        LoggingConfig logging,
        WebConfig web,
        YiANLinkConfig yianlink,
        Map<String, Object> plugins,
        List<DomainRoutingEntry> domainRouting
) {
    public DnsConfig {
        Objects.requireNonNull(server, "server");
        storage = storage == null ? StorageConfig.defaults() : storage;
        upstreams = upstreams == null ? List.of() : List.copyOf(upstreams);
        upstream = upstream == null ? UpstreamPolicy.defaults() : upstream;
        filter = filter == null ? FilterConfig.defaults() : filter;
        cache = cache == null ? CacheConfig.defaults() : cache;
        logging = logging == null ? LoggingConfig.defaults() : logging;
        web = web == null ? WebConfig.defaults() : web;
        yianlink = yianlink == null ? YiANLinkConfig.defaults() : yianlink;
        plugins = plugins == null ? Map.of() : Map.copyOf(plugins);
        domainRouting = domainRouting == null ? List.of() : List.copyOf(domainRouting);
    }

    /** 旧 10 参构造器：domainRouting 默认为空列表。 */
    public DnsConfig(ServerConfig server, StorageConfig storage, List<UpstreamEntry> upstreams,
                     UpstreamPolicy upstream, FilterConfig filter, CacheConfig cache,
                     LoggingConfig logging, WebConfig web, YiANLinkConfig yianlink,
                     Map<String, Object> plugins) {
        this(server, storage, upstreams, upstream, filter, cache, logging, web,
                yianlink, plugins, List.of());
    }

    /** 旧 9 参构造器：YiAN-Link 默认关闭。 */
    public DnsConfig(ServerConfig server, StorageConfig storage, List<UpstreamEntry> upstreams,
                     UpstreamPolicy upstream, FilterConfig filter, CacheConfig cache,
                     LoggingConfig logging, WebConfig web, Map<String, Object> plugins) {
        this(server, storage, upstreams, upstream, filter, cache, logging, web,
                YiANLinkConfig.defaults(), plugins, List.of());
    }

    /** 旧 8 参构造器：上游查询方式回退默认轮询。 */
    public DnsConfig(ServerConfig server, StorageConfig storage, List<UpstreamEntry> upstreams,
                     FilterConfig filter, CacheConfig cache, LoggingConfig logging, WebConfig web,
                     Map<String, Object> plugins) {
        this(server, storage, upstreams, UpstreamPolicy.defaults(), filter, cache, logging, web,
                YiANLinkConfig.defaults(), plugins);
    }

    public DnsConfig(ServerConfig server, List<UpstreamEntry> upstreams,
                     List<String> blocklistPaths, List<String> allowlistPaths,
                     CacheConfig cache, LoggingConfig logging, WebConfig web) {
        this(server, StorageConfig.defaults(), upstreams, UpstreamPolicy.defaults(),
                new FilterConfig(blocklistPaths, allowlistPaths, List.of(), List.of()),
                cache, logging, web, Map.of());
    }

    public List<String> blocklistPaths() {
        return filter.blocklistPaths();
    }

    public List<String> allowlistPaths() {
        return filter.allowlistPaths();
    }

    public static DnsConfig defaults() {
        return new DnsConfig(ServerConfig.defaults(), StorageConfig.defaults(),
                List.of(UpstreamEntry.defaults()), UpstreamPolicy.defaults(),
                FilterConfig.defaults(), CacheConfig.defaults(), LoggingConfig.defaults(),
                WebConfig.defaults(), YiANLinkConfig.defaults(), Map.of(), List.of());
    }

    public record ServerConfig(String bindAddress, int udpPort, int tcpPort, int threads,
                               String hostname, TlsConfig tls, DotConfig dot, DohConfig doh, DoqConfig doq,
                               boolean udpEnabled) {
        public ServerConfig {
            bindAddress = bindAddress == null || bindAddress.isBlank() ? "0.0.0.0" : bindAddress;
            hostname = hostname == null ? "" : hostname.trim();
            if (threads <= 0) {
                threads = Math.max(4, Runtime.getRuntime().availableProcessors());
            }
            tls = tls == null ? TlsConfig.defaults() : tls;
            dot = dot == null ? DotConfig.defaults() : dot;
            doh = doh == null ? DohConfig.defaults() : doh;
            doq = doq == null ? DoqConfig.defaults() : doq;
        }

        /** 旧 9 参构造器：默认启用 UDP 监听。 */
        public ServerConfig(String bindAddress, int udpPort, int tcpPort, int threads,
                            String hostname, TlsConfig tls, DotConfig dot, DohConfig doh, DoqConfig doq) {
            this(bindAddress, udpPort, tcpPort, threads, hostname, tls, dot, doh, doq, true);
        }

        public ServerConfig(String bindAddress, int udpPort, int tcpPort, int threads,
                            TlsConfig tls, DotConfig dot, DohConfig doh, DoqConfig doq) {
            this(bindAddress, udpPort, tcpPort, threads, "", tls, dot, doh, doq, true);
        }


        public ServerConfig(String bindAddress, int udpPort, int tcpPort, int threads) {
            this(bindAddress, udpPort, tcpPort, threads,
                    TlsConfig.defaults(), DotConfig.defaults(), DohConfig.defaults(), DoqConfig.defaults());
        }

        public ServerConfig(String bindAddress, int udpPort, int tcpPort) {
            this(bindAddress, udpPort, tcpPort, 0);
        }

        public static ServerConfig defaults() {
            return new ServerConfig("0.0.0.0", 53, 53, 0);
        }
    }

    /**
     * 安全传输证书材料路径：PEM 全链证书 + PEM 私钥，统一放运行目录 TLS/ 下。
     * minVersion：服务端允许的最低 TLS 版本，仅支持 TLSv1.2 / TLSv1.3（默认 TLSv1.2）；
     * TLSv1/TLSv1.1 已淘汰且被 JDK 21+ 安全默认禁用，不做兼容。
     * legacyRsaCompat：是否兼容老旧客户端（默认 false）。开启后服务端额外下发 TLS_RSA_* 套件
     * 并动态移除 JDK 禁用列表中的 TLS_RSA_* 条目，但 SSLv3/TLSv1/TLSv1.1 始终封杀；
     * 仅在最低版本为 TLSv1.2 时有效（TLS 1.3 不支持 RSA 密钥交换）。
     * 注意：DoQ（QUIC）协议规范仅支持 TLS 1.3，不受该值影响。
     */
    public record TlsConfig(String certFile, String keyFile, String minVersion,
                            boolean legacyRsaCompat) {

        public static final String DEFAULT_MIN_VERSION = "TLSv1.2";

        private static final List<String> SUPPORTED_VERSIONS = List.of("TLSv1.2", "TLSv1.3");

        public TlsConfig {
            certFile = certFile == null || certFile.isBlank() ? "TLS/fullchain.pem" : certFile.trim();
            keyFile = keyFile == null || keyFile.isBlank() ? "TLS/privkey.pem" : keyFile.trim();
            minVersion = minVersion == null || minVersion.isBlank()
                    ? DEFAULT_MIN_VERSION : minVersion.trim();
        }

        /** 旧 2 参构造器：最低 TLS 版本默认 TLSv1.2，不开启老旧客户端兼容。 */
        public TlsConfig(String certFile, String keyFile) {
            this(certFile, keyFile, DEFAULT_MIN_VERSION, false);
        }

        /** 旧 3 参构造器：不开启老旧客户端兼容。 */
        public TlsConfig(String certFile, String keyFile, String minVersion) {
            this(certFile, keyFile, minVersion, false);
        }

        /** 从最低版本开始到 TLSv1.3 的协议列表。 */
        public List<String> enabledProtocols() {
            int index = SUPPORTED_VERSIONS.indexOf(minVersion);
            return List.copyOf(SUPPORTED_VERSIONS.subList(Math.max(0, index), SUPPORTED_VERSIONS.size()));
        }

        public static List<String> supportedVersions() {
            return SUPPORTED_VERSIONS;
        }

        /** 判断原始配置值是否为受支持的最低版本（供校验器给出明确错误）。 */
        public static boolean isSupportedVersion(String raw) {
            String value = raw == null ? "" : raw.trim();
            for (String version : SUPPORTED_VERSIONS) {
                if (version.equalsIgnoreCase(value)) {
                    return true;
                }
            }
            return false;
        }


        public static TlsConfig defaults() {
            return new TlsConfig("TLS/fullchain.pem", "TLS/privkey.pem", DEFAULT_MIN_VERSION, false);
        }
    }

    /** DoT 服务端（RFC 7858）：TCP + TLS，默认端口 853。 */
    public record DotConfig(boolean enabled, int port) {
        public DotConfig {
            if (port <= 0) {
                port = 853;
            }
        }

        public static DotConfig defaults() {
            return new DotConfig(false, 853);
        }
    }

    /** DoH 服务端（RFC 8484）：HTTPS (HTTP/2)，默认端口 443，路径须以 / 开头。 */
    public record DohConfig(boolean enabled, int port, String path) {
        public DohConfig {
            if (port <= 0) {
                port = 443;
            }
            path = path == null || path.isBlank() ? "/dns-query" : path.trim();
        }

        public DohConfig(boolean enabled, int port) {
            this(enabled, port, "/dns-query");
        }

        public static DohConfig defaults() {
            return new DohConfig(false, 443, "/dns-query");
        }
    }

    /** DoQ 服务端（RFC 9250）：QUIC (UDP)，默认端口 853，可与 DoT 同端口共存。 */
    public record DoqConfig(boolean enabled, int port) {
        public DoqConfig {
            if (port <= 0) {
                port = 853;
            }
        }

        public static DoqConfig defaults() {
            return new DoqConfig(false, 853);
        }
    }

    /**
     * 数据存储根目录：查询日志等数据的落盘基准。
     * 相对路径以 Jar 包所在目录为基准解析（跨平台，不硬编码盘符）；绝对路径直接使用。
     */
    public record StorageConfig(String dataDir) {
        public StorageConfig {
            dataDir = dataDir == null || dataDir.isBlank() ? "data" : dataDir.trim();
        }

        public static StorageConfig defaults() {
            return new StorageConfig("data");
        }
    }

    /**
     * 上游服务器条目：地址 + 协议。
     *
     * <p>节点权重已全面废弃：所有节点权重由「趋势预测」策略的后台调度器
     * （{@code DynamicWeightScheduler}）每秒自动计算，不再接受用户静态输入。</p>
     */
    public record UpstreamEntry(String address, String protocol) {
        public UpstreamEntry {
            Objects.requireNonNull(address, "address");
            address = address.trim();
            protocol = protocol == null || protocol.isBlank()
                    ? "UDP" : protocol.trim().toUpperCase(Locale.ROOT);
        }

        /** 兼容旧签名：weight 已废弃并忽略，避免旧代码/旧配置文件编译或解析失败。 */
        public UpstreamEntry(String address, String protocol, int ignoredWeight) {
            this(address, protocol);
        }

        public static UpstreamEntry defaults() {
            return new UpstreamEntry("223.5.5.5", "UDP");
        }
    }

    public record FilterConfig(
            List<String> blocklistPaths,
            List<String> allowlistPaths,
            List<String> rewritePaths,
            List<ClientRules> clients
    ) {
        public FilterConfig {
            blocklistPaths = blocklistPaths == null ? List.of() : List.copyOf(blocklistPaths);
            allowlistPaths = allowlistPaths == null ? List.of() : List.copyOf(allowlistPaths);
            rewritePaths = rewritePaths == null ? List.of() : List.copyOf(rewritePaths);
            clients = clients == null ? List.of() : List.copyOf(clients);
        }

        public static FilterConfig defaults() {
            return new FilterConfig(List.of(), List.of(), List.of(), List.of());
        }
    }

    public record ClientRules(String client, List<String> blocklistPaths, List<String> allowlistPaths) {
        public ClientRules {
            Objects.requireNonNull(client, "client");
            client = client.trim();
            blocklistPaths = blocklistPaths == null ? List.of() : List.copyOf(blocklistPaths);
            allowlistPaths = allowlistPaths == null ? List.of() : List.copyOf(allowlistPaths);
        }
    }

    public record CacheConfig(boolean enabled, int maxEntries, long defaultTtlSeconds,
                              long negativeTtlSeconds, long minTtlSeconds, long maxTtlSeconds) {
        public CacheConfig {
            if (maxEntries <= 0) {
                maxEntries = 100_000;
            }
            if (defaultTtlSeconds < 0) {
                defaultTtlSeconds = 300;
            }
            if (negativeTtlSeconds < 0) {
                negativeTtlSeconds = 60;
            }
            if (minTtlSeconds < 0) {
                minTtlSeconds = 0;
            }
            if (maxTtlSeconds < 0) {
                maxTtlSeconds = 0;
            }
            if (maxTtlSeconds > 0 && minTtlSeconds > maxTtlSeconds) {
                minTtlSeconds = maxTtlSeconds;
            }
        }

        /** 旧 4 参构造器：不限制 TTL 上下限。 */
        public CacheConfig(boolean enabled, int maxEntries, long defaultTtlSeconds, long negativeTtlSeconds) {
            this(enabled, maxEntries, defaultTtlSeconds, negativeTtlSeconds, 0, 0);
        }

        public CacheConfig(boolean enabled, int maxEntries, long defaultTtlSeconds) {
            this(enabled, maxEntries, defaultTtlSeconds, 60, 0, 0);
        }

        public static CacheConfig defaults() {
            return new CacheConfig(true, 100_000, 300, 60, 0, 0);
        }
    }

    /**
     * 查询日志配置：保留时长统一以小时为单位存储（retentionHours），
     * 如 24=1天、168=7天、720=30天、2160=90天；终端显示换算见 {@link RetentionFormatter}。
     */
    public record LoggingConfig(
            boolean queryLogEnabled,
            String queryLogPath,
            int retentionHours,
            String level,
            int maxEntries,
            int bufferSize,
            String storageType,
            int statsRetentionHours
    ) {
        public static final int DEFAULT_RETENTION_HOURS = 168;
        public static final int DEFAULT_STATS_RETENTION_HOURS = 24;

        public LoggingConfig {
            queryLogPath = queryLogPath == null || queryLogPath.isBlank() ? "querylog" : queryLogPath;
            if (retentionHours <= 0) {
                retentionHours = DEFAULT_RETENTION_HOURS;
            }
            level = level == null || level.isBlank() ? "INFO" : level.trim().toUpperCase(Locale.ROOT);
            if (maxEntries <= 0) {
                maxEntries = 100_000;
            }
            if (bufferSize <= 0) {
                bufferSize = 8_192;
            }
            storageType = storageType == null || storageType.isBlank()
                    ? "JSONL" : storageType.trim().toUpperCase(Locale.ROOT);
            if (statsRetentionHours <= 0) {
                statsRetentionHours = DEFAULT_STATS_RETENTION_HOURS;
            }
        }

        /** 旧 7 参构造器：统计窗口默认 24 小时。 */
        public LoggingConfig(boolean queryLogEnabled, String queryLogPath, int retentionHours, String level,
                             int maxEntries, int bufferSize, String storageType) {
            this(queryLogEnabled, queryLogPath, retentionHours, level, maxEntries, bufferSize, storageType,
                    DEFAULT_STATS_RETENTION_HOURS);
        }

        /** 便捷构造器：第三参语义为保留天数（自动换算为小时存储）。 */
        public LoggingConfig(boolean queryLogEnabled, String queryLogPath, int retentionDays, String level) {
            this(queryLogEnabled, queryLogPath, retentionDays * 24, level, 100_000, 8_192, "JSONL",
                    DEFAULT_STATS_RETENTION_HOURS);
        }

        /** 便捷构造器：第三参语义为保留天数（自动换算为小时存储）。 */
        public LoggingConfig(boolean queryLogEnabled, String queryLogPath, int retentionDays) {
            this(queryLogEnabled, queryLogPath, retentionDays, "INFO");
        }

        public static LoggingConfig defaults() {
            return new LoggingConfig(true, "querylog", DEFAULT_RETENTION_HOURS,
                    "INFO", 100_000, 8_192, "JSONL", DEFAULT_STATS_RETENTION_HOURS);
        }
    }

    public record WebConfig(boolean enabled, String bindAddress, int port,
                            String adminUsername, String adminPassword) {
        public WebConfig {
            bindAddress = bindAddress == null || bindAddress.isBlank() ? "127.0.0.1" : bindAddress;
            adminUsername = adminUsername == null || adminUsername.isBlank() ? "admin" : adminUsername.trim();
            adminPassword = adminPassword == null || adminPassword.isBlank() ? "admin" : adminPassword;
        }

        public WebConfig(boolean enabled, String bindAddress, int port) {
            this(enabled, bindAddress, port, "admin", "admin");
        }

        public static WebConfig defaults() {
            return new WebConfig(true, "127.0.0.1", 8080, "admin", "admin");
        }
    }

    /**
     * 域名分流（Split DNS）条目：命中的域名按 domainPattern 路由到指定的上游服务器。
     * domainPattern 支持精确（www.a.com）与通配符（*.b.com，匹配任意层级子域，不含父域自身）；
     * upstreamAddress 支持 udp/tcp/dot/doh 协议前缀（缺省 udp）与可选端口（缺省按协议默认 53/53/853/443）；
     * timeoutMs 为该专属上游的独立超时（毫秒），0 表示使用默认 2000ms。
     */
    public record DomainRoutingEntry(String domainPattern, String upstreamAddress, long timeoutMs) {
        public DomainRoutingEntry {
            domainPattern = domainPattern == null ? "" : normalizePattern(domainPattern);
            upstreamAddress = upstreamAddress == null ? "" : upstreamAddress.trim();
            if (timeoutMs < 0) {
                timeoutMs = 0;
            }
        }

        /** 兼容旧签名：独立超时使用默认值（0 = 2000ms）。 */
        public DomainRoutingEntry(String domainPattern, String upstreamAddress) {
            this(domainPattern, upstreamAddress, 0);
        }

        /** 规范化：小写、去首尾空白与尾点。 */
        private static String normalizePattern(String raw) {
            String value = raw.trim().toLowerCase(Locale.ROOT);
            while (value.endsWith(".")) {
                value = value.substring(0, value.length() - 1);
            }
            return value;
        }
    }

    public List<ConfigError> validate() {
        List<ConfigError> errors = new ArrayList<>();
        ConfigValidator.validate(this, errors);
        return errors;
    }

    public Map<String, Object> toTree() {
        Map<String, Object> tree = new LinkedHashMap<>();
        Map<String, Object> serverNode = new LinkedHashMap<>();
        serverNode.put("bindAddress", server.bindAddress());
        serverNode.put("udpPort", server.udpPort());
        serverNode.put("udpEnabled", server.udpEnabled());
        serverNode.put("tcpPort", server.tcpPort());
        serverNode.put("threads", server.threads());
        serverNode.put("hostname", server.hostname());
        serverNode.put("tls", new LinkedHashMap<>(Map.of(
                "certFile", server.tls().certFile(),
                "keyFile", server.tls().keyFile(),
                "minVersion", server.tls().minVersion(),
                "legacyRsaCompat", server.tls().legacyRsaCompat())));
        serverNode.put("dot", new LinkedHashMap<>(Map.of(
                "enabled", server.dot().enabled(),
                "port", server.dot().port())));
        serverNode.put("doh", new LinkedHashMap<>(Map.of(
                "enabled", server.doh().enabled(),
                "port", server.doh().port(),
                "path", server.doh().path())));
        serverNode.put("doq", new LinkedHashMap<>(Map.of(
                "enabled", server.doq().enabled(),
                "port", server.doq().port())));
        tree.put("server", serverNode);
        Map<String, Object> storageNode = new LinkedHashMap<>();
        storageNode.put("dataDir", storage.dataDir());
        tree.put("storage", storageNode);
        List<Map<String, Object>> upstreamNodes = new ArrayList<>();
        for (UpstreamEntry entry : upstreams) {
            Map<String, Object> node = new LinkedHashMap<>();
            node.put("address", entry.address());
            node.put("protocol", entry.protocol());

            upstreamNodes.add(node);
        }
        tree.put("upstreams", upstreamNodes);
        Map<String, Object> upstreamNode = new LinkedHashMap<>();
        upstreamNode.put("strategy", upstream.strategy());
        upstreamNode.put("resetStateOnUpdate", upstream.resetStateOnUpdate());
        tree.put("upstream", upstreamNode);
        Map<String, Object> filterNode = new LinkedHashMap<>();
        filterNode.put("blocklists", new ArrayList<>(filter.blocklistPaths()));
        filterNode.put("allowlists", new ArrayList<>(filter.allowlistPaths()));
        filterNode.put("rewrites", new ArrayList<>(filter.rewritePaths()));
        List<Map<String, Object>> clientNodes = new ArrayList<>();
        for (ClientRules clientRules : filter.clients()) {
            Map<String, Object> clientNode = new LinkedHashMap<>();
            clientNode.put("client", clientRules.client());
            clientNode.put("blocklists", new ArrayList<>(clientRules.blocklistPaths()));
            clientNode.put("allowlists", new ArrayList<>(clientRules.allowlistPaths()));
            clientNodes.add(clientNode);
        }
        filterNode.put("clients", clientNodes);
        tree.put("filter", filterNode);
        Map<String, Object> cacheNode = new LinkedHashMap<>();
        cacheNode.put("enabled", cache.enabled());
        cacheNode.put("maxEntries", cache.maxEntries());
        cacheNode.put("defaultTtlSeconds", cache.defaultTtlSeconds());
        cacheNode.put("negativeTtlSeconds", cache.negativeTtlSeconds());
        cacheNode.put("minTtlSeconds", cache.minTtlSeconds());
        cacheNode.put("maxTtlSeconds", cache.maxTtlSeconds());
        tree.put("cache", cacheNode);
        Map<String, Object> loggingNode = new LinkedHashMap<>();
        loggingNode.put("queryLogEnabled", logging.queryLogEnabled());
        loggingNode.put("queryLogPath", logging.queryLogPath());
        loggingNode.put("retentionHours", logging.retentionHours());
        loggingNode.put("statsRetentionHours", logging.statsRetentionHours());
        loggingNode.put("maxEntries", logging.maxEntries());
        loggingNode.put("bufferSize", logging.bufferSize());
        loggingNode.put("storageType", logging.storageType());
        loggingNode.put("level", logging.level());
        tree.put("logging", loggingNode);
        Map<String, Object> webNode = new LinkedHashMap<>();
        webNode.put("enabled", web.enabled());
        webNode.put("bindAddress", web.bindAddress());
        webNode.put("port", web.port());
        webNode.put("adminUsername", web.adminUsername());
        webNode.put("adminPassword", web.adminPassword());
        tree.put("web", webNode);
        Map<String, Object> yianLinkNode = new LinkedHashMap<>();
        yianLinkNode.put("enabled", yianlink.enabled());
        yianLinkNode.put("port", yianlink.port());
        yianLinkNode.put("psk", yianlink.psk());
        tree.put("yianlink", yianLinkNode);
        List<Map<String, Object>> routingNodes = new ArrayList<>();
        for (DomainRoutingEntry entry : domainRouting) {
            Map<String, Object> routingNode = new LinkedHashMap<>();
            routingNode.put("domainPattern", entry.domainPattern());
            routingNode.put("upstreamAddress", entry.upstreamAddress());
            routingNode.put("timeoutMs", entry.timeoutMs());
            routingNodes.add(routingNode);
        }
        tree.put("domainRouting", routingNodes);
        tree.put("plugins", new LinkedHashMap<>(plugins));
        return tree;
    }
}