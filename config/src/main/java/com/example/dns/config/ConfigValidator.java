package com.example.dns.config;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 配置强校验：端口范围、上游协议、过滤路径、数值边界。
 * 校验通过返回空列表；失败由调用方聚合抛出 ConfigValidationException。
 */
public final class ConfigValidator {

    private static final Set<String> ALLOWED_PROTOCOLS = Set.of("UDP", "TCP", "DOT", "DOH");
    private static final Set<String> ALLOWED_STORAGE_TYPES = Set.of("JSONL", "MEMORY");

    private ConfigValidator() {
    }

    public static void validate(DnsConfig config, List<ConfigError> errors) {
        validateServer(config.server(), errors);
        validateUpstreams(config.upstreams(), errors);
        validateFilter(config.filter(), errors);
        validateCache(config.cache(), errors);
        validateLogging(config.logging(), errors);
        validateWeb(config.web(), errors);
    }

    private static void validateServer(DnsConfig.ServerConfig server, List<ConfigError> errors) {
        if (server.bindAddress().isBlank()) {
            errors.add(new ConfigError("server.bindAddress", "绑定地址不能为空"));
        }
        validatePort("server.udpPort", server.udpPort(), false, errors);
        validatePort("server.tcpPort", server.tcpPort(), true, errors);
        if (server.threads() <= 0) {
            errors.add(new ConfigError("server.threads", "线程数必须为正整数"));
        }
    }

    private static void validateUpstreams(List<DnsConfig.UpstreamEntry> upstreams, List<ConfigError> errors) {
        if (upstreams.isEmpty()) {
            errors.add(new ConfigError("upstreams", "至少配置一个上游 DNS"));
            return;
        }
        for (int i = 0; i < upstreams.size(); i++) {
            DnsConfig.UpstreamEntry entry = upstreams.get(i);
            String base = "upstreams[" + i + "]";
            if (entry.address().isBlank()) {
                errors.add(new ConfigError(base + ".address", "上游地址不能为空"));
            }
            if (!ALLOWED_PROTOCOLS.contains(entry.protocol())) {
                errors.add(new ConfigError(base + ".protocol",
                        "不支持的协议: " + entry.protocol() + "（允许 UDP/TCP/DOT/DOH）"));
            }
            if (entry.weight() <= 0) {
                errors.add(new ConfigError(base + ".weight", "权重必须为正整数"));
            }
        }
    }

    private static void validateFilter(DnsConfig.FilterConfig filter, List<ConfigError> errors) {
        validatePathList("filter.blocklists", filter.blocklistPaths(), errors);
        validatePathList("filter.allowlists", filter.allowlistPaths(), errors);
        validatePathList("filter.rewrites", filter.rewritePaths(), errors);
        for (int i = 0; i < filter.clients().size(); i++) {
            DnsConfig.ClientRules clientRules = filter.clients().get(i);
            if (clientRules.client().isBlank()) {
                errors.add(new ConfigError("filter.clients[" + i + "].client", "客户端匹配表达式不能为空"));
            }
            validatePathList("filter.clients[" + i + "].blocklists", clientRules.blocklistPaths(), errors);
            validatePathList("filter.clients[" + i + "].allowlists", clientRules.allowlistPaths(), errors);
        }
    }

    private static void validatePathList(String path, List<String> paths, List<ConfigError> errors) {
        for (int i = 0; i < paths.size(); i++) {
            if (paths.get(i).isBlank()) {
                errors.add(new ConfigError(path + "[" + i + "]", "规则文件路径不能为空"));
            }
        }
    }

    private static void validateCache(DnsConfig.CacheConfig cache, List<ConfigError> errors) {
        if (cache.maxEntries() <= 0) {
            errors.add(new ConfigError("cache.maxEntries", "缓存容量必须为正整数"));
        }
        if (cache.defaultTtlSeconds() < 0) {
            errors.add(new ConfigError("cache.defaultTtlSeconds", "默认 TTL 不能为负"));
        }
        if (cache.negativeTtlSeconds() < 0) {
            errors.add(new ConfigError("cache.negativeTtlSeconds", "负缓存 TTL 不能为负"));
        }
    }

    private static void validateLogging(DnsConfig.LoggingConfig logging, List<ConfigError> errors) {
        if (logging.retentionDays() <= 0) {
            errors.add(new ConfigError("logging.retentionDays", "日志保留天数必须为正整数"));
        }
        if (logging.maxEntries() <= 0) {
            errors.add(new ConfigError("logging.maxEntries", "查询日志内存最大条目必须为正整数"));
        }
        if (logging.bufferSize() <= 0) {
            errors.add(new ConfigError("logging.bufferSize", "查询日志缓冲大小必须为正整数"));
        }
        if (!ALLOWED_STORAGE_TYPES.contains(logging.storageType())) {
            errors.add(new ConfigError("logging.storageType",
                    "不支持的存储类型: " + logging.storageType() + "（允许 JSONL/MEMORY）"));
        }
    }

    private static void validateWeb(DnsConfig.WebConfig web, List<ConfigError> errors) {
        if (web.adminUsername().isBlank()) {
            errors.add(new ConfigError("web.adminUsername", "管理员用户名不能为空"));
        }
        if (web.adminPassword().isBlank()) {
            errors.add(new ConfigError("web.adminPassword", "管理员密码不能为空"));
        }
        if (!web.enabled()) {
            return;
        }
        if (web.bindAddress().isBlank()) {
            errors.add(new ConfigError("web.bindAddress", "Web 绑定地址不能为空"));
        }
        validatePort("web.port", web.port(), false, errors);
    }

    private static void validatePort(String path, int port, boolean allowZero, List<ConfigError> errors) {
        if (allowZero && port == 0) {
            return;
        }
        if (port < 1 || port > 65535) {
            errors.add(new ConfigError(path, "端口必须在 1-65535 范围内，实际: " + port));
        }
    }

    static boolean isKnownLogLevel(String level) {
        return switch (level.toUpperCase(Locale.ROOT)) {
            case "TRACE", "DEBUG", "INFO", "WARN", "ERROR" -> true;
            default -> false;
        };
    }
}