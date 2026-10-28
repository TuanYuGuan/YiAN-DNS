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
        FilterConfig filter,
        CacheConfig cache,
        LoggingConfig logging,
        WebConfig web,
        Map<String, Object> plugins
) {
    public DnsConfig {
        Objects.requireNonNull(server, "server");
        storage = storage == null ? StorageConfig.defaults() : storage;
        upstreams = upstreams == null ? List.of() : List.copyOf(upstreams);
        filter = filter == null ? FilterConfig.defaults() : filter;
        cache = cache == null ? CacheConfig.defaults() : cache;
        logging = logging == null ? LoggingConfig.defaults() : logging;
        web = web == null ? WebConfig.defaults() : web;
        plugins = plugins == null ? Map.of() : Map.copyOf(plugins);
    }

    public DnsConfig(ServerConfig server, List<UpstreamEntry> upstreams,
                     List<String> blocklistPaths, List<String> allowlistPaths,
                     CacheConfig cache, LoggingConfig logging, WebConfig web) {
        this(server, StorageConfig.defaults(), upstreams,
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
                List.of(UpstreamEntry.defaults()),
                FilterConfig.defaults(), CacheConfig.defaults(), LoggingConfig.defaults(),
                WebConfig.defaults(), Map.of());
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

    /** 安全传输证书材料路径：PEM 全链证书 + PEM 私钥，统一放运行目录 TLS/ 下。 */
    public record TlsConfig(String certFile, String keyFile) {
        public TlsConfig {
            certFile = certFile == null || certFile.isBlank() ? "TLS/fullchain.pem" : certFile.trim();
            keyFile = keyFile == null || keyFile.isBlank() ? "TLS/privkey.pem" : keyFile.trim();
        }

        public static TlsConfig defaults() {
            return new TlsConfig("TLS/fullchain.pem", "TLS/privkey.pem");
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

    public record UpstreamEntry(String address, String protocol, int weight) {
        public UpstreamEntry {
            Objects.requireNonNull(address, "address");
            address = address.trim();
            protocol = protocol == null || protocol.isBlank()
                    ? "UDP" : protocol.trim().toUpperCase(Locale.ROOT);
            if (weight <= 0) {
                weight = 1;
            }
        }

        public static UpstreamEntry defaults() {
            return new UpstreamEntry("223.5.5.5", "UDP", 1);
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
                "keyFile", server.tls().keyFile())));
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
            node.put("weight", entry.weight());
            upstreamNodes.add(node);
        }
        tree.put("upstreams", upstreamNodes);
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
        tree.put("plugins", new LinkedHashMap<>(plugins));
        return tree;
    }
}