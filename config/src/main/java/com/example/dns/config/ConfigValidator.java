package com.example.dns.config;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 配置强校验：端口范围、上游协议、过滤路径、数值边界、安全传输（DoT/DoH/DoQ）端口冲突与路径格式。
 * 校验通过返回空列表；失败由调用方聚合抛出 ConfigValidationException。
 */
public final class ConfigValidator {

    private static final Set<String> ALLOWED_PROTOCOLS = Set.of("UDP", "TCP", "DOT", "DOH");
    private static final Set<String> ALLOWED_STORAGE_TYPES = Set.of("JSONL", "MEMORY");
    private static final Pattern DOH_PATH_PATTERN = Pattern.compile("^/[a-zA-Z0-9_\\-/]*$");

    private ConfigValidator() {
    }

    public static void validate(DnsConfig config, List<ConfigError> errors) {
        validateServer(config.server(), errors);
        validateStorage(config.storage(), errors);
        validateSecureTransports(config.server(), errors);
        validateYiANLink(config, errors);
        validateUpstreams(config.upstreams(), errors);
        validateUpstreamPolicy(config.upstream(), errors);
        validateFilter(config.filter(), errors);
        validateCache(config.cache(), errors);
        validateLogging(config.logging(), errors);
        validateWeb(config.web(), errors);
    }

    /**
     * YiAN-Link 校验：启用时端口合法、PSK 必须为 256 位 Base64，
     * 且不得与既有 TCP 监听（明文 TCP / DoT / DoH）端口冲突。
     */
    private static void validateYiANLink(DnsConfig config, List<ConfigError> errors) {
        YiANLinkConfig link = config.yianlink();
        if (!link.enabled()) {
            return;
        }
        validatePort("yianlink.port", link.port(), false, errors);
        if (link.psk().isBlank()) {
            errors.add(new ConfigError("yianlink.psk",
                    "启用 YiAN-Link 时必须配置 256 位 Base64 预共享密钥"));
        } else {
            try {
                byte[] raw = java.util.Base64.getDecoder().decode(link.psk());
                if (raw.length != 32) {
                    errors.add(new ConfigError("yianlink.psk",
                            "PSK 必须为 256 位（Base64 解码后 32 字节），当前 " + raw.length * 8 + " 位"));
                }
            } catch (IllegalArgumentException e) {
                errors.add(new ConfigError("yianlink.psk", "PSK 不是合法的 Base64 文本"));
            }
        }
        DnsConfig.ServerConfig server = config.server();
        if (server.tcpPort() > 0 && link.port() == server.tcpPort()) {
            errors.add(new ConfigError("yianlink.port",
                    "YiAN-Link 与 server.tcpPort 均为 TCP 监听且端口相同: " + link.port()));
        }
        if (server.dot().enabled() && link.port() == server.dot().port()) {
            errors.add(new ConfigError("yianlink.port",
                    "YiAN-Link 与 DoT 均为 TCP 监听且端口相同: " + link.port()));
        }
        if (server.doh().enabled() && link.port() == server.doh().port()) {
            errors.add(new ConfigError("yianlink.port",
                    "YiAN-Link 与 DoH 均为 TCP 监听且端口相同: " + link.port()));
        }
    }

    private static void validateStorage(DnsConfig.StorageConfig storage, List<ConfigError> errors) {
        if (storage.dataDir().isBlank()) {
            errors.add(new ConfigError("storage.dataDir", "数据存储目录不能为空"));
        }
    }

    private static void validateServer(DnsConfig.ServerConfig server, List<ConfigError> errors) {
        if (server.bindAddress().isBlank()) {
            errors.add(new ConfigError("server.bindAddress", "绑定地址不能为空"));
        }
        validatePort("server.udpPort", server.udpPort(), false, errors);
        validatePort("server.tcpPort", server.tcpPort(), true, errors);
        if (!server.udpEnabled() && server.tcpPort() <= 0) {
            errors.add(new ConfigError("server.udpEnabled",
                    "UDP 与 TCP 至少启用一种明文传输协议（当前 UDP 已关闭且 TCP 端口为 0）"));
        }
        if (server.threads() <= 0) {
            errors.add(new ConfigError("server.threads", "线程数必须为正整数"));
        }
        if (!server.hostname().isBlank() && !isValidHostname(server.hostname())) {
            errors.add(new ConfigError("server.hostname",
                    "非法的对外服务域名格式: " + server.hostname()
                            + "（应为纯域名如 dns.example.com，不含协议头/端口/路径/空格）"));
        }
    }

    /** DNS 主机名格式：点分标签，标签 1-63 位 ASCII 字母数字或连字符（首尾不得为连字符），总长 ≤253。 */
    static boolean isValidHostname(String hostname) {
        if (hostname.isEmpty() || hostname.length() > 253) {
            return false;
        }
        for (String label : hostname.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-")) {
                return false;
            }
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                boolean asciiAlnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9');
                if (!asciiAlnum && c != '-') {
                    return false;
                }
            }
        }
        return true;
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

    private static void validateUpstreamPolicy(UpstreamPolicy policy,
                                               List<ConfigError> errors) {
        if (!policy.isSupported()) {
            errors.add(new ConfigError("upstream.strategy",
                    "不支持的上游查询方式: " + policy.strategy()
                            + "（仅支持 ROUND_ROBIN 负载均衡 / PARALLEL 并行请求）"));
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
        if (cache.minTtlSeconds() < 0) {
            errors.add(new ConfigError("cache.minTtlSeconds", "最小缓存 TTL 不能为负（0 表示不限制）"));
        }
        if (cache.maxTtlSeconds() < 0) {
            errors.add(new ConfigError("cache.maxTtlSeconds", "最大缓存 TTL 不能为负（0 表示不限制）"));
        }
        if (cache.maxTtlSeconds() > 0 && cache.minTtlSeconds() > cache.maxTtlSeconds()) {
            errors.add(new ConfigError("cache.minTtlSeconds",
                    "最小缓存 TTL 不能大于最大缓存 TTL（" + cache.maxTtlSeconds() + "）"));
        }
    }

    private static void validateLogging(DnsConfig.LoggingConfig logging, List<ConfigError> errors) {
        if (logging.retentionHours() <= 0) {
            errors.add(new ConfigError("logging.retentionHours",
                    "日志保留时长（小时）必须为正整数，如 24=1天、168=7天、720=30天、2160=90天"));
        }
        if (logging.maxEntries() <= 0) {
            errors.add(new ConfigError("logging.maxEntries", "查询日志内存最大条目必须为正整数"));
        }
        if (logging.bufferSize() <= 0) {
            errors.add(new ConfigError("logging.bufferSize", "查询日志缓冲大小必须为正整数"));
        }
        if (logging.statsRetentionHours() <= 0 || logging.statsRetentionHours() > 8760) {
            errors.add(new ConfigError("logging.statsRetentionHours",
                    "统计保存时长（小时）必须在 1-8760 之间，如 24=1天、168=7天"));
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

    /**
     * 安全传输校验：启用任一协议（DoT/DoH/DoQ）时证书路径必填、端口合法、
     * DoH 路径格式拦截；端口冲突按传输族预判——
     * TCP 族（tcpPort/DoT/DoH）与 UDP 族（udpPort/DoQ）内部同端口必冲突；
     * 安全协议端口与明文 DNS 端口数字重叠也报错（避免运维混淆）；
     * 唯一例外：DoT(TCP) 与 DoQ(UDP) 同端口合法（RFC 7858/9250 默认共享 853）。
     */
    private static void validateSecureTransports(DnsConfig.ServerConfig server, List<ConfigError> errors) {
        DnsConfig.TlsConfig tls = server.tls();
        DnsConfig.DotConfig dot = server.dot();
        DnsConfig.DohConfig doh = server.doh();
        DnsConfig.DoqConfig doq = server.doq();
        boolean anyEnabled = dot.enabled() || doh.enabled() || doq.enabled();
        if (anyEnabled) {
            if (tls.certFile() == null || tls.certFile().isBlank()) {
                errors.add(new ConfigError("server.tls.certFile", "启用 DoT/DoH/DoQ 时证书文件路径不能为空"));
            }
            if (tls.keyFile() == null || tls.keyFile().isBlank()) {
                errors.add(new ConfigError("server.tls.keyFile", "启用 DoT/DoH/DoQ 时私钥文件路径不能为空"));
            }
        }
        if (!DnsConfig.TlsConfig.isSupportedVersion(tls.minVersion())) {
            errors.add(new ConfigError("server.tls.minVersion",
                    "最低 TLS 版本仅支持 TLSv1.2 / TLSv1.3（不兼容已淘汰的 TLSv1/TLSv1.1），实际: "
                            + tls.minVersion()));
        }
        if (tls.legacyRsaCompat() && "TLSv1.3".equalsIgnoreCase(tls.minVersion())) {
            errors.add(new ConfigError("server.tls.legacyRsaCompat",
                    "TLS 1.3 不支持 RSA 密钥交换，兼容老旧客户端需将 server.tls.minVersion 设为 TLSv1.2"));
        }
        if (dot.enabled()) {
            validatePort("server.dot.port", dot.port(), false, errors);
            if (dot.port() == server.tcpPort()) {
                errors.add(new ConfigError("server.dot.port",
                        "DoT 与 server.tcpPort 均为 TCP 监听且端口相同: " + dot.port()));
            }
            if (server.udpEnabled() && dot.port() == server.udpPort()) {
                errors.add(new ConfigError("server.dot.port",
                        "DoT 端口不得与明文 DNS 端口 server.udpPort 重叠: " + dot.port()));
            }
        }
        if (doh.enabled()) {
            validatePort("server.doh.port", doh.port(), false, errors);
            if (doh.port() == server.tcpPort()) {
                errors.add(new ConfigError("server.doh.port",
                        "DoH 与 server.tcpPort 均为 TCP 监听且端口相同: " + doh.port()));
            }
            if (server.udpEnabled() && doh.port() == server.udpPort()) {
                errors.add(new ConfigError("server.doh.port",
                        "DoH 端口不得与明文 DNS 端口 server.udpPort 重叠: " + doh.port()));
            }
            if (dot.enabled() && doh.port() == dot.port()) {
                errors.add(new ConfigError("server.doh.port",
                        "DoH 与 DoT 均为 TCP 监听且端口相同: " + doh.port()));
            }
            if (doh.path() == null || !DOH_PATH_PATTERN.matcher(doh.path()).matches()) {
                errors.add(new ConfigError("server.doh.path",
                        "DoH 路径必须以 / 开头且仅含字母/数字/下划线/连字符/斜杠，实际: " + doh.path()));
            }
        }
        if (doq.enabled()) {
            validatePort("server.doq.port", doq.port(), false, errors);
            if (server.udpEnabled() && doq.port() == server.udpPort()) {
                errors.add(new ConfigError("server.doq.port",
                        "DoQ 与 server.udpPort 均为 UDP 监听且端口相同: " + doq.port()));
            }
            if (server.tcpPort() > 0 && doq.port() == server.tcpPort()) {
                errors.add(new ConfigError("server.doq.port",
                        "DoQ 端口不得与明文 DNS 端口 server.tcpPort 重叠: " + doq.port()));
            }
            // DoT(TCP) 与 DoQ(UDP) 同端口为 RFC 默认用法，不报错
        }
    }

    static boolean isKnownLogLevel(String level) {
        return switch (level.toUpperCase(Locale.ROOT)) {
            case "TRACE", "DEBUG", "INFO", "WARN", "ERROR" -> true;
            default -> false;
        };
    }
}