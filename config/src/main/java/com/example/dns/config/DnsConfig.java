package com.example.dns.config;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * 全局配置契约：server / upstreams / filter / cache / logging / web / plugins。
 * 每个子模型自带默认值与轻校验；启动级强校验由 ConfigValidator 统一执行。
 */
public record DnsConfig(
        ServerConfig server,
        List<UpstreamEntry> upstreams,
        FilterConfig filter,
        CacheConfig cache,
        LoggingConfig logging,
        WebConfig web,
        Map<String, Object> plugins
) {
    public DnsConfig {
        Objects.requireNonNull(server, "server");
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
        this(server, upstreams, new FilterConfig(blocklistPaths, allowlistPaths, List.of(), List.of()),
                cache, logging, web, Map.of());
    }

    public List<String> blocklistPaths() {
        return filter.blocklistPaths();
    }

    public List<String> allowlistPaths() {
        return filter.allowlistPaths();
    }

    public static DnsConfig defaults() {
        return new DnsConfig(ServerConfig.defaults(), List.of(UpstreamEntry.defaults()),
                FilterConfig.defaults(), CacheConfig.defaults(), LoggingConfig.defaults(),
                WebConfig.defaults(), Map.of());
    }

    public record ServerConfig(String bindAddress, int udpPort, int tcpPort, int threads) {
        public ServerConfig {
            bindAddress = bindAddress == null || bindAddress.isBlank() ? "0.0.0.0" : bindAddress;
            if (threads <= 0) {
                threads = Math.max(4, Runtime.getRuntime().availableProcessors());
            }
        }

        public ServerConfig(String bindAddress, int udpPort, int tcpPort) {
            this(bindAddress, udpPort, tcpPort, 0);
        }

        public static ServerConfig defaults() {
            return new ServerConfig("0.0.0.0", 53, 53, 0);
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

    public record CacheConfig(boolean enabled, int maxEntries, long defaultTtlSeconds, long negativeTtlSeconds) {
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
        }

        public CacheConfig(boolean enabled, int maxEntries, long defaultTtlSeconds) {
            this(enabled, maxEntries, defaultTtlSeconds, 60);
        }

        public static CacheConfig defaults() {
            return new CacheConfig(true, 100_000, 300, 60);
        }
    }

    public record LoggingConfig(
            boolean queryLogEnabled,
            String queryLogPath,
            int retentionDays,
            String level,
            int maxEntries,
            int bufferSize,
            String storageType
    ) {
        public LoggingConfig {
            queryLogPath = queryLogPath == null || queryLogPath.isBlank() ? "data/querylog" : queryLogPath;
            if (retentionDays <= 0) {
                retentionDays = 7;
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
        }

        public LoggingConfig(boolean queryLogEnabled, String queryLogPath, int retentionDays, String level) {
            this(queryLogEnabled, queryLogPath, retentionDays, level, 100_000, 8_192, "JSONL");
        }

        public LoggingConfig(boolean queryLogEnabled, String queryLogPath, int retentionDays) {
            this(queryLogEnabled, queryLogPath, retentionDays, "INFO");
        }

        public static LoggingConfig defaults() {
            return new LoggingConfig(true, "data/querylog", 7, "INFO", 100_000, 8_192, "JSONL");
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
        tree.put("server", new LinkedHashMap<>(Map.of(
                "bindAddress", server.bindAddress(),
                "udpPort", server.udpPort(),
                "tcpPort", server.tcpPort(),
                "threads", server.threads())));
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
        tree.put("cache", cacheNode);
        Map<String, Object> loggingNode = new LinkedHashMap<>();
        loggingNode.put("queryLogEnabled", logging.queryLogEnabled());
        loggingNode.put("queryLogPath", logging.queryLogPath());
        loggingNode.put("retentionDays", logging.retentionDays());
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