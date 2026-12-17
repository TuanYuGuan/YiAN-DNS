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

import java.net.InetAddress;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 配置强校验：端口范围、上游协议、过滤路径、数值边界、安全传输（DoT/DoH/DoQ）端口冲突与路径格式。
 * 校验通过返回空列表；失败由调用方聚合抛出 ConfigValidationException。
 */
public final class ConfigValidator {

    private static final Set<String> ALLOWED_PROTOCOLS =
            Set.of("UDP", "TCP", "DOT", "DOH", "YIANLINK");

    private static final Pattern DOH_PATH_PATTERN = Pattern.compile("^/[a-zA-Z0-9_\\-/]*$");

    private ConfigValidator() {
    }

    public static void validate(DnsConfig config, List<ConfigError> errors) {
        validateServer(config.server(), errors);
        if (config.compliance().level2Enabled() && config.server().allowRecursion().isEmpty()) {
            System.err.println("[WARN] 等保二级递归 ACL 已启用，但 server.allowRecursion 为空："
                    + "所有非本地 Zone 的递归查询将返回 REFUSED（未授权即拒绝）");
        }
        validateStorage(config, errors);
        validateSecureTransports(config.server(), errors);
        validateYiANLink(config, errors);
        validateUpstreams(config.upstreams(), errors);
        validateUpstreamPolicy(config.upstream(), errors);
        validateDomainRouting(config, errors);
        validateFilter(config.filter(), errors);
        validateCache(config.cache(), errors);
        validateLogging(config.logging(), errors);
        validateWeb(config.web(), errors);
        validateCompliance(config, errors);
    }

    /**
     * 等保二级合规校验：开启合规时管理面必须有 TLS 出口——
     * 要么配置内置 HTTPS 证书（certFile + keyFile），要么显式启用前置反代模式。
     * 缺失时拒绝加载/保存配置（启动期同样会失败），杜绝静默降级为明文。
     * <p>H4：合规开启时必须保留 DNS 访问日志（logging.queryLogEnabled=true），
     * 关闭采集即失去等保二级「安全审计/访问留痕」的数据源。</p>
     */
    private static void validateCompliance(DnsConfig config, List<ConfigError> errors) {
        if (!config.compliance().level2Enabled()) {
            return;
        }
        DnsConfig.WebTlsConfig tls = config.web().tls();
        if (!tls.terminatedByProxy() && !tls.configured()) {
            errors.add(new ConfigError("web.tls.certFile",
                    "等保二级合规已开启：必须配置 web.tls.certFile 与 web.tls.keyFile，"
                            + "或设置 web.tls.terminatedByProxy=true 使用前置反代终结 TLS"));
        }
        // H4：合规开启时 DNS 访问日志采集必须保持开启（等保留痕数据源）
        if (!config.logging().queryLogEnabled()) {
            errors.add(new ConfigError("logging.queryLogEnabled",
                    "等保二级合规已开启：logging.queryLogEnabled 必须为 true"
                            + "（DNS 访问日志是安全审计与溯源的强制留痕数据源）"));
        }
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
        validatePsk("yianlink.psk", link.psk(),
                "启用 YiAN-Link 时必须配置 256 位 Base64 预共享密钥", errors);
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

    /** 等保二级审计日志最低留存：180 天（毫秒）。 */
    private static final long LEVEL2_AUDIT_MIN_RETENTION_MILLIS = 180L * 24 * 3_600_000L;
    /** 等保二级 DNS 访问日志最低留存：180 天（毫秒）。 */
    private static final long LEVEL2_QUERY_LOG_MIN_RETENTION_MILLIS = 180L * 24 * 3_600_000L;

    private static void validateStorage(DnsConfig config, List<ConfigError> errors) {
        DnsConfig.StorageConfig storage = config.storage();
        if (storage.dataDir().isBlank()) {
            errors.add(new ConfigError("storage.dataDir", "数据存储目录不能为空"));
        }
        validateRetention("storage.statisticsRetention", storage.statisticsRetention(), errors);
        validateRetention("storage.queryLogRetention", storage.queryLogRetention(), errors);
        validateRetention("storage.auditLogRetention", storage.auditLogRetention(), errors);
        validateLevel2QueryLogRetention(config, errors);
        validateLevel2AuditRetention(config, errors);
    }

    /**
     * 等保二级 DNS 访问日志留存下限校验（后端独立执行，不依赖前端置灰）：
     * 合规开启时 {@code storage.queryLogRetention} 必须 ≥ 180 天。
     * 错误信息只说明字段与最小值，不回显其他配置内容。
     */
    private static void validateLevel2QueryLogRetention(DnsConfig config,
                                                        List<ConfigError> errors) {
        if (!config.compliance().level2Enabled()) {
            return;
        }
        long millis = RetentionMillis.parseToMillis(config.storage().queryLogRetention());
        if (millis != RetentionMillis.INVALID && millis < LEVEL2_QUERY_LOG_MIN_RETENTION_MILLIS) {
            errors.add(new ConfigError("storage.queryLogRetention",
                    "等保二级要求 DNS 访问日志留存不少于 180 天"
                            + "（storage.queryLogRetention 最小值为 180d）"));
        }
    }

    /**
     * 等保二级审计留存下限校验（后端独立执行，不依赖前端置灰）：
     * 合规开启时 {@code storage.auditLogRetention} 必须 ≥ 180 天。
     * 错误信息只说明字段与最小值，不回显其他配置内容。
     */
    private static void validateLevel2AuditRetention(DnsConfig config, List<ConfigError> errors) {
        if (!config.compliance().level2Enabled()) {
            return;
        }
        long millis = RetentionMillis.parseToMillis(config.storage().auditLogRetention());
        if (millis != RetentionMillis.INVALID && millis < LEVEL2_AUDIT_MIN_RETENTION_MILLIS) {
            errors.add(new ConfigError("storage.auditLogRetention",
                    "等保二级要求审计日志留存不少于 180 天（storage.auditLogRetention 最小值为 180d）"));
        }
    }

    /** 保留时长语法校验：仅接受 {@link RetentionMillis} 可解析的正数时长文本（如 36h、7d）。 */
    private static void validateRetention(String path, String raw, List<ConfigError> errors) {
        if (!RetentionMillis.isValid(raw)) {
            errors.add(new ConfigError(path,
                    "保留时长格式非法: " + raw + "（示例 " + String.join("/", RetentionMillis.PRESETS)
                            + "，或自定义小时/天数如 36h、3d）"));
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
        validateAllowRecursion(server.allowRecursion(), errors);
    }

    /** 等保二级递归 ACL：逐项校验 IPv4/IPv6 地址或 CIDR，非法格式启动失败。 */
    private static void validateAllowRecursion(List<String> allowRecursion,
                                               List<ConfigError> errors) {
        if (allowRecursion == null) {
            return;
        }
        for (int i = 0; i < allowRecursion.size(); i++) {
            if (!isValidCidr(allowRecursion.get(i))) {
                errors.add(new ConfigError("server.allowRecursion[" + i + "]",
                        "递归 ACL 必须是合法的 IPv4/IPv6 地址或 CIDR，如 192.168.0.0/16"));
            }
        }
    }

    /** 严格地址/CIDR 语法：不接受通配符、逗号组合或主机名解析。 */
    static boolean isValidCidr(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        String text = value.trim();
        if (text.equals("*") || text.equalsIgnoreCase("all") || text.contains(",")) {
            return false;
        }
        String address = text;
        int prefix = -1;
        int slash = text.indexOf('/');
        if (slash >= 0) {
            address = text.substring(0, slash).trim();
            try {
                prefix = Integer.parseInt(text.substring(slash + 1).trim());
            } catch (NumberFormatException e) {
                return false;
            }
        }
        // 只接受数字 IPv4 或含冒号的 IPv6 字面量，避免 InetAddress 把主机名解析成地址
        if (!address.matches("[0-9A-Fa-f:.]+")
                || (!address.contains(".") && !address.contains(":"))) {
            return false;
        }
        try {
            int max = InetAddress.getByName(address).getAddress().length * 8;
            return prefix < 0 ? true : prefix >= 0 && prefix <= max;
        } catch (Exception e) {
            return false;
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
            if ("HTTP".equalsIgnoreCase(entry.protocol())) {
                errors.add(new ConfigError(base + ".protocol", "不支持 HTTP 明文上游"));
            } else if (!ALLOWED_PROTOCOLS.contains(entry.protocol())) {
                errors.add(new ConfigError(base + ".protocol",
                        "不支持的协议: " + entry.protocol() + "（允许 UDP/TCP/DOT/DOH/YIANLINK）"));
            }
            // YIANLINK 上游必须携带条目级 psk（编解码与对端监听密钥同值校验）
            if ("YIANLINK".equals(entry.protocol())) {
                validatePsk(base + ".psk", entry.psk(),
                        "YIANLINK 上游必须配置 psk（256 位 Base64 预共享密钥）", errors);
            }
        }
    }

    /**
     * PSK 文本校验：非空 + Base64 可解码 + 解码后恰为 32 字节（256 位）。
     * 供服务端 {@code yianlink.psk} 与上游条目 {@code upstreams[i].psk} 两处共用；
     * 空值提示语由调用方按场景传入，其余两条错误文案两场景一致。
     */
    private static void validatePsk(String path, String psk, String blankHint,
                                    List<ConfigError> errors) {
        if (psk == null || psk.isBlank()) {
            errors.add(new ConfigError(path, blankHint));
            return;
        }
        try {
            byte[] raw = java.util.Base64.getDecoder().decode(psk);
            if (raw.length != 32) {
                errors.add(new ConfigError(path,
                        "PSK 必须为 256 位（Base64 解码后 32 字节），当前 " + raw.length * 8 + " 位"));
            }
        } catch (IllegalArgumentException e) {
            errors.add(new ConfigError(path, "PSK 不是合法的 Base64 文本"));
        }
    }

    private static void validateUpstreamPolicy(UpstreamPolicy policy,
                                               List<ConfigError> errors) {
        if (!policy.isSupported()) {
            errors.add(new ConfigError("upstream.strategy",
                    "不支持的上游查询方式: " + policy.strategy()
                            + "（仅支持 ROUND_ROBIN 负载均衡 / TREND_PREDICTION 趋势预测 / PARALLEL 并行请求）"));
        }
    }

    /**
     * 域名分流（Split DNS）校验：
     * 1. domainPattern 必须是合法域名（可带 "*." 通配符前缀，通配符仅允许出现在最前且父域须合法）；
     * 2. upstreamAddress 支持 udp/tcp/dot/doh 协议前缀与可选端口，host 须为合法 IP 或主机名；
     * 3. 环路防护（防自杀）：指定上游不得指向本网关自身的 DNS 监听地址——
     *    host 为本机地址（回环 / 0.0.0.0 / :: / bindAddress / 本机网卡 IP / localhost / 对外域名）
     *    且端口命中任一 DNS 监听端口（UDP/TCP/DoT/DoH/DoQ/YiAN-Link）即判定为环路，整体拒绝保存；
     * 4. 相同 domainPattern 重复出现视为配置歧义，直接报错。
     */
    private static void validateDomainRouting(DnsConfig config, List<ConfigError> errors) {
        List<DnsConfig.DomainRoutingEntry> rules = config.domainRouting();
        if (rules.isEmpty()) {
            return;
        }
        Set<Integer> listenPorts = dnsListenPorts(config);
        Set<InetAddress> selfAddresses = collectSelfAddresses(config.server().bindAddress());
        Set<String> seenPatterns = new java.util.HashSet<>();
        for (int i = 0; i < rules.size(); i++) {
            DnsConfig.DomainRoutingEntry entry = rules.get(i);
            String base = "domainRouting[" + i + "]";
            String pattern = entry.domainPattern();
            if (pattern.isEmpty()) {
                errors.add(new ConfigError(base + ".domainPattern", "域名规则不能为空"));
                continue;
            }
            boolean wildcard = pattern.startsWith("*.");
            String parentDomain = wildcard ? pattern.substring(2) : pattern;
            if (parentDomain.isEmpty() || !isValidHostname(parentDomain)) {
                errors.add(new ConfigError(base + ".domainPattern",
                        "非法的域名规则: " + entry.domainPattern()
                                + "（支持精确域名如 www.a.com，或通配符如 *.b.com）"));
                continue;
            }
            if (wildcard && !parentDomain.contains(".")) {
                errors.add(new ConfigError(base + ".domainPattern",
                        "通配符规则必须包含合法父域（如 *.b.com），不允许 *. 单独使用"));
                continue;
            }
            if (!seenPatterns.add(pattern)) {
                errors.add(new ConfigError(base + ".domainPattern",
                        "域名规则重复定义: " + pattern));
                continue;
            }
            AddressTarget target = parseAddressTarget(entry.upstreamAddress());
            if (target == null) {
                errors.add(new ConfigError(base + ".upstreamAddress",
                        "非法的指定上游地址: " + entry.upstreamAddress()
                                + "（支持 udp/tcp/dot/tls/doh/https 协议前缀，缺省 udp；"
                                + "可选端口，缺省 53/53/853/443；DoH 可带路径如 https://doh.pub/dns-query；"
                                + "IPv6 可写裸地址 2a10:...:4663 或带端口 [2a10:...]:53）"));
                continue;
            }
            if (listenPorts.contains(target.port) && isSelfAddress(target.host(),
                    selfAddresses, config.server().bindAddress(), config.server().hostname())) {
                errors.add(new ConfigError(base + ".upstreamAddress",
                        "指定上游不得指向本网关自身的 DNS 监听地址（" + entry.upstreamAddress()
                                + "），否则查询会被无限转发回本网关形成死循环"));
            }
        }
    }

    /** 当前配置下全部 DNS 监听端口（明文 UDP/TCP、DoT/DoH/DoQ、YiAN-Link）。 */
    private static Set<Integer> dnsListenPorts(DnsConfig config) {
        DnsConfig.ServerConfig server = config.server();
        Set<Integer> ports = new java.util.HashSet<>();
        if (server.udpEnabled()) {
            ports.add(server.udpPort());
        }
        if (server.tcpPort() > 0) {
            ports.add(server.tcpPort());
        }
        if (server.dot().enabled()) {
            ports.add(server.dot().port());
        }
        if (server.doh().enabled()) {
            ports.add(server.doh().port());
        }
        if (server.doq().enabled()) {
            ports.add(server.doq().port());
        }
        if (config.yianlink().enabled()) {
            ports.add(config.yianlink().port());
        }
        return ports;
    }

    /**
     * 本机地址集合：bindAddress 解析结果 + 全部网卡地址 + 本机回环地址。
     * 仅在配置校验时调用一次，不进入查询热路径。
     */
    private static Set<InetAddress> collectSelfAddresses(String bindAddress) {
        Set<InetAddress> addresses = new java.util.HashSet<>();
        try {
            InetAddress bound = InetAddress.getByName(bindAddress);
            addresses.add(bound);
            if (bound.isAnyLocalAddress()) {
                addresses.add(InetAddress.getByName("127.0.0.1"));
                addresses.add(InetAddress.getByName("::1"));
            }
        } catch (Exception ignored) {
            // bindAddress 非法由 validateServer 单独报告
        }
        try {
            java.util.Enumeration<java.net.NetworkInterface> nifs =
                    java.net.NetworkInterface.getNetworkInterfaces();
            while (nifs != null && nifs.hasMoreElements()) {
                java.util.Enumeration<InetAddress> addrs = nifs.nextElement().getInetAddresses();
                while (addrs.hasMoreElements()) {
                    addresses.add(addrs.nextElement());
                }
            }
        } catch (Exception ignored) {
            // 网卡枚举失败时退化为 bindAddress + 回环判断
        }
        try {
            addresses.add(InetAddress.getLocalHost());
        } catch (Exception ignored) {
            // 保留已收集地址
        }
        return addresses;
    }

    /**
     * 环路判定：host 是否解析为本机地址。
     * 仅对 IP 字面量与 localhost 做本地判定（不做 DNS 网络解析，避免校验路径阻塞）；
     * 域名 host 额外与 bindAddress / server.hostname 文本比对。
     */
    private static boolean isSelfAddress(String host, Set<InetAddress> selfAddresses,
                                         String bindAddress, String hostname) {
        if ("localhost".equalsIgnoreCase(host)) {
            return true;
        }
        if (host.equalsIgnoreCase(bindAddress)) {
            return true;
        }
        if (hostname != null && !hostname.isEmpty() && host.equalsIgnoreCase(hostname)) {
            return true;
        }
        InetAddress literal = parseLiteralAddress(host);
        if (literal == null) {
            return false;
        }
        if (literal.isAnyLocalAddress() || literal.isLoopbackAddress()) {
            return true;
        }
        for (InetAddress self : selfAddresses) {
            if (self.equals(literal)) {
                return true;
            }
        }
        return false;
    }

    /** 仅解析 IP 字面量（点分 IPv4 / 含冒号 IPv6），域名返回 null（避免校验路径触发 DNS 查询）。 */
    private static InetAddress parseLiteralAddress(String host) {
        String value = host;
        if (value.startsWith("[") && value.endsWith("]") && value.contains(":")) {
            value = value.substring(1, value.length() - 1);
        }
        boolean looksLikeIpv6 = value.indexOf(':') >= 0;
        boolean looksLikeIpv4 = looksLikeIpv4(value);
        if (!looksLikeIpv6 && !looksLikeIpv4) {
            return null;
        }
        try {
            InetAddress address = InetAddress.getByName(value);
            // getByName 对字面量不发起网络解析；若传入的是可解析域名会被上面的前缀判断拦截
            return address;
        } catch (Exception e) {
            return null;
        }
    }

    /** 点分 IPv4 字面量判断：恰好 4 段且每段为 1-3 位纯数字。 */
    private static boolean looksLikeIpv4(String host) {
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * 解析分流上游地址：{@code [scheme://][userinfo@]host[:port][/path]}。
     * scheme 白名单 udp/tcp/dot/tls/doh/https（缺省 udp）、端口缺省按协议默认（53/53/853/443）、
     * 仅 DoH 允许携带路径——与运行期 UpstreamAddressParser 的契约保持一致，
     * 避免“运行期可用的写法在保存时被 400 拦截”。
     */
    private static AddressTarget parseAddressTarget(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String value = raw.trim();
        boolean pathScheme = false;
        int schemeEnd = value.indexOf("://");
        int port = -1;
        if (schemeEnd > 0) {
            String scheme = value.substring(0, schemeEnd).toLowerCase(Locale.ROOT);
            int defaultPort = switch (scheme) {
                case "udp", "tcp" -> 53;
                case "dot", "tls" -> 853;
                case "doh", "https" -> 443;
                default -> -1;
            };
            if (defaultPort < 0) {
                return null;
            }
            pathScheme = "doh".equals(scheme) || "https".equals(scheme);
            port = defaultPort;
            value = value.substring(schemeEnd + 3);
        }
        if (value.isEmpty()) {
            return null;
        }
        // 可选 userinfo（RFC 3986）：与运行期解析器一致，剥离后仅保留主机部分
        int at = value.lastIndexOf('@');
        if (at >= 0) {
            value = value.substring(at + 1);
            if (value.isEmpty()) {
                return null;
            }
        }
        // DoH 允许携带路径（含 query）；其余协议带路径视为非法，与运行期契约一致
        int slash = value.indexOf('/');
        if (slash >= 0) {
            if (!pathScheme) {
                return null;
            }
            value = value.substring(0, slash);
            if (value.isEmpty()) {
                return null;
            }
        }
        String host;
        int bracketEnd = value.indexOf(']');
        if (value.charAt(0) == '[' && bracketEnd > 0) {
            // IPv6 括号形式 [::1]:53
            host = value.substring(1, bracketEnd);
            String rest = value.substring(bracketEnd + 1);
            if (rest.startsWith(":") && isAllDigits(rest.substring(1))) {
                port = Integer.parseInt(rest.substring(1));
            } else if (!rest.isEmpty()) {
                return null;
            }
        } else {
            host = value;
            int lastColon = value.lastIndexOf(':');
            if (lastColon >= 0 && value.indexOf(':') == lastColon) {
                String suffix = value.substring(lastColon + 1);
                if (!suffix.isEmpty() && isAllDigits(suffix)) {
                    port = Integer.parseInt(suffix);
                    host = value.substring(0, lastColon);
                }
            }
        }
        if (host.isEmpty()) {
            return null;
        }
        boolean literal = host.indexOf(':') >= 0 || looksLikeIpv4(host);
        if (literal) {
            String stripped = host.startsWith("[") && host.endsWith("]")
                    ? host.substring(1, host.length() - 1) : host;
            if (parseLiteralAddress(stripped) == null) {
                return null;
            }
        } else if (!isValidHostname(host) && !"localhost".equalsIgnoreCase(host)) {
            return null;
        }
        // 未写协议前缀且未写端口的裸地址（裸域名、裸 IPv6、无端口 [IPv6]）：缺省 udp/53。
        // 裸 IPv6 含多个冒号不会进入上面的 host:port 拆分，port 停留在 -1，必须在此补缺省值，
        // 与运行期 UpstreamAddressParser 的“未显式写端口按协议取默认端口”语义保持一致。
        if (port < 0) {
            port = 53;
        }
        if (port < 1 || port > 65535) {
            return null;
        }
        return new AddressTarget(host, port);
    }

    private static boolean isAllDigits(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private record AddressTarget(String host, int port) {
    }

    private static void validateFilter(DnsConfig.FilterConfig filter, List<ConfigError> errors) {
        if (filter.aiDgaThreshold() <= 0.0 || filter.aiDgaThreshold() > 1.0) {
            errors.add(new ConfigError("filter.aiDgaThreshold",
                    "AI 疑似 DGA 阈值需在 (0,1] 之间: " + filter.aiDgaThreshold()));
        }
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

    /**
     * 查询日志校验（v1.1.0-Beta3 起仅存内存参数与统计窗口）。
     * 旧 JSONL 字段（queryLogPath/storageType/retentionHours/retentionDays）
     * 已从模型删除，残留于配置文件时静默忽略、不再校验。
     */
    private static void validateLogging(DnsConfig.LoggingConfig logging, List<ConfigError> errors) {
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
        // 审计 syslog 可选转发：仅在配置了 host 时校验端口（默认 514）
        if (!logging.auditSyslogHost().isBlank()) {
            validatePort("logging.auditSyslogPort", logging.auditSyslogPort(), false, errors);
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
        // B2/H5：可信反代源白名单逐项校验（复用递归 ACL 的严格 CIDR 语法）
        List<String> trustedProxies = web.tls().trustedProxies();
        for (int i = 0; i < trustedProxies.size(); i++) {
            if (!isValidCidr(trustedProxies.get(i))) {
                errors.add(new ConfigError("web.tls.trustedProxies[" + i + "]",
                        "可信反代源必须是合法的 IPv4/IPv6 地址或 CIDR，如 127.0.0.1/32"));
            }
        }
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