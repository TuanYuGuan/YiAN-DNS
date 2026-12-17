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
        List<DomainRoutingEntry> domainRouting,
        ComplianceConfig compliance
) {
    public DnsConfig {
        Objects.requireNonNull(server, "server");
        compliance = compliance == null ? ComplianceConfig.defaults() : compliance;
        storage = storage == null ? StorageConfig.defaults() : storage;
        // 等保二级审计：未显式配置时采用 180d 默认值；显式值保持原样，
        // 由 ConfigValidator 独立执行 ≥180d 校验（90d 等低于下限会被拒绝保存/加载）。
        if (compliance.level2Enabled() && !storage.auditLogRetentionConfigured()) {
            storage = new StorageConfig(storage.dataDir(), storage.statisticsRetention(),
                    storage.queryLogRetentionConfigured() ? storage.queryLogRetention() : null,
                    StorageConfig.DEFAULT_AUDIT_LOG_RETENTION_LEVEL2);
        }
        // 等保二级访问日志：未显式配置时采用 180d 默认值；显式值保持原样，
        // 由 ConfigValidator 独立执行 ≥180d 校验（7d 等低于下限会被拒绝保存/加载）。
        if (compliance.level2Enabled() && !storage.queryLogRetentionConfigured()) {
            storage = new StorageConfig(storage.dataDir(), storage.statisticsRetention(),
                    StorageConfig.DEFAULT_QUERY_LOG_RETENTION_LEVEL2,
                    storage.auditLogRetentionConfigured() ? storage.auditLogRetention() : null);
        }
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

    /**
     * 兼容 v1.2.0-Beta.3 及之前的 11 参构造器：
     * 等保二级合规开关默认关闭（行为与此前完全一致）。
     */
    public DnsConfig(ServerConfig server, StorageConfig storage, List<UpstreamEntry> upstreams,
                     UpstreamPolicy upstream, FilterConfig filter, CacheConfig cache,
                     LoggingConfig logging, WebConfig web, YiANLinkConfig yianlink,
                     Map<String, Object> plugins, List<DomainRoutingEntry> domainRouting) {
        this(server, storage, upstreams, upstream, filter, cache, logging, web,
                yianlink, plugins, domainRouting, ComplianceConfig.defaults());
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

    /**
     * DNS 数据面监听配置。
     * bindAddress：单一监听地址文本，可为 IPv4、IPv6 字面量（如 {@code ::1}）或主机名，默认 {@code 0.0.0.0}。
     * <p>
     * ipv6Enabled（v1.1.0 新增，默认 false，关闭时行为与升级前完全一致）：
     * <ul>
     *   <li>{@code bindAddress} 为 IPv4 通配 {@code 0.0.0.0} 时切换为绑定 IPv6 通配 {@code ::}（双栈），
     *       各传输监听器在 bind 前显式尝试 {@code IPV6_V6ONLY=false}：Windows 11 环境下
     *       绑定 {@code ::} 的 IPv6 双栈行为已实测符合操作系统预期（IPv4/IPv6 客户端同时可达），
     *       显式设置用于对齐其它平台差异；macOS 等其它系统请按需验证；</li>
     *   <li>{@code bindAddress} 已是 IPv6 字面量时直接按其绑定（不受本开关影响，旧版即可用）；</li>
     *   <li>{@code bindAddress} 显式指定非通配 IPv4 地址或主机名时保持原绑定，启动时 WARN 提示
     *       ipv6Enabled 不生效，避免破坏既有 IPv4 用户。</li>
     * </ul>
     * 注意 UDP 与 TCP 的绑定差异：JDK 的 {@code DatagramSocket(InetSocketAddress)} 构造即绑定，
     * 无法在创建与绑定之间插入 socket option，双栈必须拆成“unbound 创建 → setOption → bind”两步；
     * {@code ServerSocket} 本就分创建与绑定两步，仅需在 bind 前追加 {@code setOption}。
     * JDK HttpServer（Web 管理面）无 socket option 通道，绑定 {@code ::} 后 IPv4 可达性
     * 取决于操作系统 IPV6_V6ONLY 默认值（Linux 通常双栈、Windows 通常纯 IPv6）。
     * <p>
     * recursionEnabled（v1.1.0 新增，默认 true）：全局递归开关，控制本网关是否作为
     * 递归服务器对外提供外部解析（RFC 1034 §6.2）。与 RA 标志位的契约：
     * <ul>
     *   <li>命中本地 Zone（权威应答，含 CNAME 跨界的部分权威）：无论本开关取值，
     *       响应 RA 强制为 0（权威数据不经递归获得）；</li>
     *   <li>未命中本地 Zone：开关开启时转发上游且 RA=1；关闭时直接返回 REFUSED
     *       （RFC 标准行为），RA=0；</li>
     *   <li>AA 位保持原有逻辑：命中 Zone 时 AA=1，未命中时 AA=0。</li>
     * </ul>
     * RA 的最终校准统一在 {@code DnsHandlerPipeline#finish} 出口执行，防止缓存
     * 复用对象携带过期标志位。
     */
    public record ServerConfig(String bindAddress, int udpPort, int tcpPort, int threads,
                               String hostname, TlsConfig tls, DotConfig dot, DohConfig doh, DoqConfig doq,
                               boolean udpEnabled, boolean ipv6Enabled, boolean recursionEnabled,
                               int maxRequestTime, List<String> allowRecursion) {
        /** server.maxRequestTime 缺省值（秒）：连接建立到读完完整报文的绝对时限。 */
        public static final int DEFAULT_MAX_REQUEST_TIME_SECONDS = 10;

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
            // 绝对超时钳制：非正数回退默认 10 秒（防误配 0 关闭防御）
            maxRequestTime = maxRequestTime <= 0
                    ? DEFAULT_MAX_REQUEST_TIME_SECONDS : maxRequestTime;
            allowRecursion = allowRecursion == null ? List.of() : allowRecursion.stream()
                    .filter(Objects::nonNull)
                    .map(String::trim)
                    .filter(value -> !value.isEmpty())
                    .toList();
        }

        /** 兼容旧 13 参构造器：递归 ACL 默认空列表。 */
        public ServerConfig(String bindAddress, int udpPort, int tcpPort, int threads,
                            String hostname, TlsConfig tls, DotConfig dot, DohConfig doh, DoqConfig doq,
                            boolean udpEnabled, boolean ipv6Enabled, boolean recursionEnabled,
                            int maxRequestTime) {
            this(bindAddress, udpPort, tcpPort, threads, hostname, tls, dot, doh, doq,
                    udpEnabled, ipv6Enabled, recursionEnabled, maxRequestTime, List.of());
        }

        /** 旧 10 参构造器：默认关闭 IPv6（保持 v1.0.x 行为）、开启全局递归。 */
        public ServerConfig(String bindAddress, int udpPort, int tcpPort, int threads,
                            String hostname, TlsConfig tls, DotConfig dot, DohConfig doh, DoqConfig doq,
                            boolean udpEnabled) {
            this(bindAddress, udpPort, tcpPort, threads, hostname, tls, dot, doh, doq,
                    udpEnabled, false, true);
        }

        /** 兼容 v1.1.0-Beta3 及之前的 11 参构造器：全局递归默认开启（recursionEnabled=true）。 */
        public ServerConfig(String bindAddress, int udpPort, int tcpPort, int threads,
                            String hostname, TlsConfig tls, DotConfig dot, DohConfig doh, DoqConfig doq,
                            boolean udpEnabled, boolean ipv6Enabled) {
            this(bindAddress, udpPort, tcpPort, threads, hostname, tls, dot, doh, doq,
                    udpEnabled, ipv6Enabled, true);
        }

        /** 兼容 v1.1.0-RC2 及之前的 12 参构造器：绝对超时默认 10 秒。 */
        public ServerConfig(String bindAddress, int udpPort, int tcpPort, int threads,
                            String hostname, TlsConfig tls, DotConfig dot, DohConfig doh, DoqConfig doq,
                            boolean udpEnabled, boolean ipv6Enabled, boolean recursionEnabled) {
            this(bindAddress, udpPort, tcpPort, threads, hostname, tls, dot, doh, doq,
                    udpEnabled, ipv6Enabled, recursionEnabled, DEFAULT_MAX_REQUEST_TIME_SECONDS);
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

        /**
         * 实际用于监听的地址文本（ipv6Enabled 语义的唯一换算点，全部监听器共用）：
         * 未开启 IPv6 时恒等于 bindAddress；开启且 bindAddress 为 IPv4 通配 {@code 0.0.0.0}
         * 时返回 IPv6 通配 {@code ::}；其余（显式 IPv6 / 显式 IPv4 / 主机名）原样返回。
         */
        public String listenBindAddress() {
            if (!ipv6Enabled) {
                return bindAddress;
            }
            if (IPV4_WILDCARD.equals(bindAddress)) {
                return IPV6_WILDCARD;
            }
            return bindAddress;
        }

        /** ipv6Enabled 开关是否真正产生了 IPv6 监听（显式 IPv4/主机名时开关被忽略）。 */
        public boolean isIpv6ListenEffective() {
            return ipv6Enabled && listenBindAddress().indexOf(':') >= 0;
        }

        public static ServerConfig defaults() {
            return new ServerConfig("0.0.0.0", 53, 53, 0);
        }
    }

    /** IPv4 通配地址文本（默认监听值）。 */
    private static final String IPV4_WILDCARD = "0.0.0.0";
    /** IPv6 通配地址文本（ipv6Enabled 开启后的双栈绑定值）。 */
    private static final String IPV6_WILDCARD = "::";

    /**
     * 安全传输证书材料路径：PEM 全链证书 + PEM 私钥，统一放运行目录 TLS/ 下。
     * minVersion：DoT/DoH 共用的最低 TLS 版本，仅支持 TLSv1.2 / TLSv1.3（默认 TLSv1.3）；
     * TLSv1.2 仅作为老客户端过渡配置保留（仍只启用现代 ECDHE/AEAD 套件）；
     * TLSv1/TLSv1.1 已淘汰且被 JDK 21+ 安全默认禁用，不做兼容。
     * 注意：DoQ（QUIC）协议规范仅支持 TLS 1.3，不受该值影响。
     */
    public record TlsConfig(String certFile, String keyFile, String minVersion) {

        public static final String DEFAULT_MIN_VERSION = "TLSv1.3";

        private static final List<String> SUPPORTED_VERSIONS = List.of("TLSv1.2", "TLSv1.3");

        public TlsConfig {
            certFile = certFile == null || certFile.isBlank() ? "TLS/fullchain.pem" : certFile.trim();
            keyFile = keyFile == null || keyFile.isBlank() ? "TLS/privkey.pem" : keyFile.trim();
            minVersion = minVersion == null || minVersion.isBlank()
                    ? DEFAULT_MIN_VERSION : minVersion.trim();
        }

        /** 旧 2 参构造器：最低 TLS 版本默认 TLSv1.3。 */
        public TlsConfig(String certFile, String keyFile) {
            this(certFile, keyFile, DEFAULT_MIN_VERSION);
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
            return new TlsConfig("TLS/fullchain.pem", "TLS/privkey.pem", DEFAULT_MIN_VERSION);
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
     * 数据存储配置：SQLite 落盘根目录与三类数据各自的保留时长。
     * <p>
     * dataDir：查询日志、统计库等运行数据的落盘基准目录，相对路径以 Jar 包所在目录为基准
     * 解析（跨平台，不硬编码盘符）；绝对路径直接使用。
     * <p>
     * 三个保留时长（v1.1.0 SQLite 持久化新增，互不影响，供定时清理任务按表独立执行
     * {@code DELETE WHERE timestamp < now - retention}）：
     * <ul>
     *   <li>{@code statisticsRetention}：statistics 表聚合统计行的保留时长（默认 30d）；</li>
     *   <li>{@code queryLogRetention}：query_logs 表解析日志的保留时长（默认 7d；
     *       等保二级合规开启且未显式配置时生效默认值为 180d）；</li>
     *   <li>{@code auditLogRetention}：audit_logs 表操作日志的保留时长（默认 90d；
     *       等保二级合规开启且未显式配置时生效默认值为 180d）。</li>
     * </ul>
     * 取值语法见 {@link RetentionMillis}：{@code 1h/6h/12h/1d/7d/30d/90d/180d} 或自定义
     * （如 {@code 36h}）；空白或非法值回退对应默认值。
     */
    public record StorageConfig(String dataDir,
                                String statisticsRetention,
                                String queryLogRetention,
                                String auditLogRetention) {
        public static final String DEFAULT_STATISTICS_RETENTION = "30d";
        public static final String DEFAULT_QUERY_LOG_RETENTION = "7d";
        public static final String DEFAULT_AUDIT_LOG_RETENTION = "90d";
        /** 等保二级合规开启且 queryLogRetention 未显式配置时的默认保留时长。 */
        public static final String DEFAULT_QUERY_LOG_RETENTION_LEVEL2 = "180d";
        /** 等保二级合规开启且 auditLogRetention 未显式配置时的默认保留时长。 */
        public static final String DEFAULT_AUDIT_LOG_RETENTION_LEVEL2 = "180d";

        public StorageConfig {
            dataDir = dataDir == null || dataDir.isBlank() ? "data" : dataDir.trim();
            statisticsRetention = statisticsRetention == null || statisticsRetention.isBlank()
                    ? DEFAULT_STATISTICS_RETENTION : statisticsRetention.trim();
            // null/空白保留「未显式配置」语义：有效值由访问器按历史口径返回 7d；
            // 合规开启时由 DnsConfig 构造器注入 180d，关闭后重新加载可回到 7d（不固化）。
            queryLogRetention = queryLogRetention == null || queryLogRetention.isBlank()
                    ? null : queryLogRetention.trim();
            // null/空白保留「未显式配置」语义：有效值由访问器按历史口径返回 90d；
            // 合规开启时由 DnsConfig 构造器注入 180d，关闭后重新加载可回到 90d（不固化）。
            auditLogRetention = auditLogRetention == null || auditLogRetention.isBlank()
                    ? null : auditLogRetention.trim();
        }

        /** 访问日志保留时长：未显式配置时返回历史默认 7d（合规开启场景由 DnsConfig 注入 180d）。 */
        @Override
        public String queryLogRetention() {
            return queryLogRetention == null ? DEFAULT_QUERY_LOG_RETENTION : queryLogRetention;
        }

        /** 是否显式配置了 queryLogRetention（用于区分「未配置→合规默认 180d」与「显式 7d→拒绝」）。 */
        public boolean queryLogRetentionConfigured() {
            return queryLogRetention != null;
        }

        /** 审计日志保留时长：未显式配置时返回历史默认 90d（合规开启场景由 DnsConfig 注入 180d）。 */
        @Override
        public String auditLogRetention() {
            return auditLogRetention == null ? DEFAULT_AUDIT_LOG_RETENTION : auditLogRetention;
        }

        /** 是否显式配置了 auditLogRetention（用于区分「未配置→合规默认 180d」与「显式 90d→拒绝」）。 */
        public boolean auditLogRetentionConfigured() {
            return auditLogRetention != null;
        }

        /** 旧 1 参构造器：三个保留时长使用各自默认值（查询/审计保持「未显式配置」语义）。 */
        public StorageConfig(String dataDir) {
            this(dataDir, DEFAULT_STATISTICS_RETENTION, null, null);
        }

        public static StorageConfig defaults() {
            return new StorageConfig("data");
        }
    }

    /**
     * 上游服务器条目：地址 + 协议（+ YiAN-Link 条目级预共享密钥）。
     *
     * <p>节点权重已全面废弃：所有节点权重由「趋势预测」策略的后台调度器
     * （{@code DynamicWeightScheduler}）每秒自动计算，不再接受用户静态输入。</p>
     *
     * <p>{@code psk} 仅 {@code YIANLINK} 协议使用（256 位 Base64，对端
     * {@code yianlink.psk} 同值），其余协议为 null；配置回写（toTree）只在
     * 非空时输出，避免污染其它协议条目。</p>
     */
    public record UpstreamEntry(String address, String protocol, String psk) {
        public UpstreamEntry {
            Objects.requireNonNull(address, "address");
            address = address.trim();
            protocol = protocol == null || protocol.isBlank()
                    ? "UDP" : protocol.trim().toUpperCase(Locale.ROOT);
            psk = psk == null || psk.isBlank() ? null : psk.trim();
        }

        /** 两参形态：无条目级 PSK（UDP/TCP/DOT/DOH 场景）。 */
        public UpstreamEntry(String address, String protocol) {
            this(address, protocol, null);
        }

        /** 兼容旧签名：weight 已废弃并忽略，避免旧代码/旧配置文件编译或解析失败。 */
        public UpstreamEntry(String address, String protocol, int ignoredWeight) {
            this(address, protocol, null);
        }

        public static UpstreamEntry defaults() {
            return new UpstreamEntry("223.5.5.5", "UDP");
        }
    }


    /**
     * 过滤段配置。
     *
     * @param blocklistPaths 全局黑名单文件路径列表
     * @param allowlistPaths 全局白名单文件路径列表
     * @param rewritePaths   全局域名改写文件路径列表
     * @param clients        客户端级规则（IP/CIDR 匹配）
     * @param aiDgaEnabled   AI 疑似 DGA 检测开关（观察模式：仅落盘不拦截）
     * @param aiDgaThreshold AI 检测落盘阈值，须 (0,1]，越界回退 0.90
     * @param aiModelVersion 特征库版本偏好：{@code auto}（跟随云端最新）或
     *                       语义化 {@code vX.Y.Z}、带代号后缀 {@code vX.Y.Z-Codename}
     *                       （如 {@code v1.0.2-Lite}，网关应用指定版本）；
     *                       null/空白/非法形态净化为 {@code auto}
     * @param aiReportEnabled AI 疑似威胁云端上报开关（众包降噪闭环：高危判定后
     *                        仅 {@code domain+probability} 异步入队上报，默认关闭）
     * @param aiDgaMode      AI 引擎运行模式：{@code OBSERVE}（默认，仅告警不拦截）
     *                        / {@code BLOCK}（高危 NXDOMAIN）；null 净化为 OBSERVE
     */
    public record FilterConfig(
            List<String> blocklistPaths,
            List<String> allowlistPaths,
            List<String> rewritePaths,
            List<ClientRules> clients,
            boolean aiDgaEnabled,
            double aiDgaThreshold,
            String aiModelVersion,
            boolean aiReportEnabled,
            AiDgaMode aiDgaMode
    ) {
        /** AI 疑似 DGA 检测默认阈值：模型恶意概率超过该值才落盘（观察模式，绝不拦截）。 */
        public static final double DEFAULT_AI_DGA_THRESHOLD = 0.90;

        /** 特征库版本默认偏好：跟随云端最新发布。 */
        public static final String DEFAULT_AI_MODEL_VERSION = "auto";

        /** 语义化版本形态（与 API-Server AiModelStore 校验同口径，允许「-代号」后缀）。 */
        private static final java.util.regex.Pattern AI_MODEL_VERSION_PATTERN =
                java.util.regex.Pattern.compile("^v\\d+\\.\\d+\\.\\d+(?:-[A-Za-z0-9]{1,32})?$");

        public FilterConfig {
            blocklistPaths = blocklistPaths == null ? List.of() : List.copyOf(blocklistPaths);
            allowlistPaths = allowlistPaths == null ? List.of() : List.copyOf(allowlistPaths);
            rewritePaths = rewritePaths == null ? List.of() : List.copyOf(rewritePaths);
            clients = clients == null ? List.of() : List.copyOf(clients);
            if (!(aiDgaThreshold > 0.0 && aiDgaThreshold <= 1.0)) {
                aiDgaThreshold = DEFAULT_AI_DGA_THRESHOLD;
            }
            String version = aiModelVersion == null ? "" : aiModelVersion.trim();
            if (!DEFAULT_AI_MODEL_VERSION.equals(version)
                    && !AI_MODEL_VERSION_PATTERN.matcher(version).matches()) {
                version = DEFAULT_AI_MODEL_VERSION;
            }
            aiModelVersion = version;
            aiDgaMode = aiDgaMode == null ? AiDgaMode.OBSERVE : aiDgaMode;
        }

        /** 兼容旧 8 参签名（无运行模式）：默认观察模式，绝不拦截。 */
        public FilterConfig(List<String> blocklistPaths, List<String> allowlistPaths,
                            List<String> rewritePaths, List<ClientRules> clients,
                            boolean aiDgaEnabled, double aiDgaThreshold,
                            String aiModelVersion, boolean aiReportEnabled) {
            this(blocklistPaths, allowlistPaths, rewritePaths, clients, aiDgaEnabled,
                    aiDgaThreshold, aiModelVersion, aiReportEnabled, AiDgaMode.OBSERVE);
        }

        /** 兼容旧 7 参签名（无上报开关）：云端上报默认关闭。 */
        public FilterConfig(List<String> blocklistPaths, List<String> allowlistPaths,
                            List<String> rewritePaths, List<ClientRules> clients,
                            boolean aiDgaEnabled, double aiDgaThreshold,
                            String aiModelVersion) {
            this(blocklistPaths, allowlistPaths, rewritePaths, clients, aiDgaEnabled,
                    aiDgaThreshold, aiModelVersion, false);
        }


        /** 兼容旧 6 参签名：版本偏好默认 {@code auto}。 */
        public FilterConfig(List<String> blocklistPaths, List<String> allowlistPaths,
                            List<String> rewritePaths, List<ClientRules> clients,
                            boolean aiDgaEnabled, double aiDgaThreshold) {
            this(blocklistPaths, allowlistPaths, rewritePaths, clients, aiDgaEnabled,
                    aiDgaThreshold, DEFAULT_AI_MODEL_VERSION, false);
        }

        /** 兼容旧 4 参签名：AI 疑似 DGA 检测默认关闭、阈值 0.90。 */
        public FilterConfig(List<String> blocklistPaths, List<String> allowlistPaths,
                            List<String> rewritePaths, List<ClientRules> clients) {
            this(blocklistPaths, allowlistPaths, rewritePaths, clients, false,
                    DEFAULT_AI_DGA_THRESHOLD);
        }

        public static FilterConfig defaults() {
            return new FilterConfig(List.of(), List.of(), List.of(), List.of(), false,
                    DEFAULT_AI_DGA_THRESHOLD);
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
     * 查询日志配置（开关与内存参数）。
     * <p>
     * <b>v1.1.0-Beta3 起配置弃用说明：</b>JSONL 文件通道已整体移除，解析日志
     * 唯一持久化通道为 SQLite {@code query_logs} 表。旧字段
     * {@code logging.queryLogPath}、{@code logging.storageType}、
     * {@code logging.retentionHours}（及更早的 {@code logging.retentionDays}）
     * 已从内存模型删除：残留在配置文件中时映射层静默忽略、校验器不报错，
     * 启动日志输出
     * {@code [INFO] 已弃用 JSONL 日志通道，统一使用 SQLite 持久化}；
     * 解析日志保留时长统一由 {@code storage.queryLogRetention} 控制（SQLite 生效）。
     * <p>
     * 现存字段：{@code queryLogEnabled} 查询日志总开关（关闭后不再采集/落盘）；
     * {@code level} 日志级别；{@code maxEntries} 内存环形缓冲容量；
     * {@code bufferSize} 异步落盘队列容量；{@code statsRetentionHours} 统计
     * 小时桶滚动窗口（1-8760 小时）。
     */
    public record LoggingConfig(
            boolean queryLogEnabled,
            String level,
            int maxEntries,
            int bufferSize,
            int statsRetentionHours,
            String auditSyslogHost,
            int auditSyslogPort
    ) {
        public static final int DEFAULT_STATS_RETENTION_HOURS = 24;
        /** 审计日志可选 syslog 转发默认端口（RFC 5426 UDP）。 */
        public static final int DEFAULT_AUDIT_SYSLOG_PORT = 514;

        public LoggingConfig {
            level = level == null || level.isBlank() ? "INFO" : level.trim().toUpperCase(Locale.ROOT);
            if (maxEntries <= 0) {
                maxEntries = 100_000;
            }
            if (bufferSize <= 0) {
                bufferSize = 8_192;
            }
            if (statsRetentionHours <= 0) {
                statsRetentionHours = DEFAULT_STATS_RETENTION_HOURS;
            }
            auditSyslogHost = auditSyslogHost == null ? "" : auditSyslogHost.trim();
            // 未配置端口（<=0）回落默认 514；显式非法端口保留给 ConfigValidator 报错
            if (auditSyslogPort <= 0) {
                auditSyslogPort = DEFAULT_AUDIT_SYSLOG_PORT;
            }
        }

        /** 兼容旧 5 参构造器：syslog 转发默认关闭。 */
        public LoggingConfig(boolean queryLogEnabled, String level, int maxEntries,
                             int bufferSize, int statsRetentionHours) {
            this(queryLogEnabled, level, maxEntries, bufferSize, statsRetentionHours, "",
                    DEFAULT_AUDIT_SYSLOG_PORT);
        }

        public static LoggingConfig defaults() {
            return new LoggingConfig(true, "INFO", 100_000, 8_192,
                    DEFAULT_STATS_RETENTION_HOURS);
        }
    }

    public record WebConfig(boolean enabled, String bindAddress, int port,
                            String adminUsername, String adminPassword, WebTlsConfig tls) {
        public WebConfig {
            bindAddress = bindAddress == null || bindAddress.isBlank() ? "127.0.0.1" : bindAddress;
            adminUsername = adminUsername == null || adminUsername.isBlank() ? "admin" : adminUsername.trim();
            adminPassword = adminPassword == null || adminPassword.isBlank() ? "admin" : adminPassword;
            tls = tls == null ? WebTlsConfig.defaults() : tls;
        }

        /** 兼容旧 5 参签名：未配置管理面 TLS（关闭合规时行为完全不变）。 */
        public WebConfig(boolean enabled, String bindAddress, int port,
                         String adminUsername, String adminPassword) {
            this(enabled, bindAddress, port, adminUsername, adminPassword, WebTlsConfig.defaults());
        }

        public WebConfig(boolean enabled, String bindAddress, int port) {
            this(enabled, bindAddress, port, "admin", "admin");
        }

        public static WebConfig defaults() {
            return new WebConfig(true, "127.0.0.1", 8080, "admin", "admin");
        }
    }

    /**
     * Web 管理面 TLS 配置（等保二级 A4）。
     *
     * <p>仅在 {@code compliance.level2Enabled=true} 时生效；关闭合规时完全忽略，
     * 保持历史 HTTP 明文行为。</p>
     *
     * @param certFile         证书 PEM 路径（支持证书链，leaf 在前）
     * @param keyFile          私钥 PEM 路径（PKCS#8，未加密）
     * @param hstsEnabled      是否注入 HSTS（默认 true）
     * @param terminatedByProxy 是否由前置反代终结 TLS（true 时程序只监听回环并校验
     *                          {@code X-Forwarded-Proto: https}，不要求证书）
     * @param trustedProxies   可信反代源 CIDR 白名单（B2/H5）：仅回环或列表内的远端
     *                          发来的 {@code X-Forwarded-Proto} 才被信任；默认空=仅回环
     */
    public record WebTlsConfig(String certFile, String keyFile, boolean hstsEnabled,
                            boolean terminatedByProxy, List<String> trustedProxies) {
        public WebTlsConfig {
            certFile = certFile == null ? "" : certFile.trim();
            keyFile = keyFile == null ? "" : keyFile.trim();
            trustedProxies = trustedProxies == null ? List.of() : trustedProxies.stream()
                    .filter(java.util.Objects::nonNull)
                    .map(String::trim)
                    .filter(value -> !value.isEmpty())
                    .toList();
        }

        /** 兼容旧 4 参构造：trustedProxies 默认空（XFP 仅回环可信）。 */
        public WebTlsConfig(String certFile, String keyFile, boolean hstsEnabled,
                            boolean terminatedByProxy) {
            this(certFile, keyFile, hstsEnabled, terminatedByProxy, List.of());
        }

        public static WebTlsConfig defaults() {
            return new WebTlsConfig("", "", true, false, List.of());
        }

        /** 证书与私钥是否都已配置。 */
        public boolean configured() {
            return !certFile.isBlank() && !keyFile.isBlank();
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
                "minVersion", server.tls().minVersion())));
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
        serverNode.put("recursionEnabled", server.recursionEnabled());
        // 等保二级递归 ACL：空列表在合规开启时表示全部拒绝（前端回显空数组）
        serverNode.put("allowRecursion", new ArrayList<>(server.allowRecursion()));
        tree.put("server", serverNode);
        Map<String, Object> storageNode = new LinkedHashMap<>();
        storageNode.put("dataDir", storage.dataDir());
        storageNode.put("statisticsRetention", storage.statisticsRetention());
        storageNode.put("queryLogRetention", storage.queryLogRetention());
        storageNode.put("auditLogRetention", storage.auditLogRetention());
        tree.put("storage", storageNode);
        List<Map<String, Object>> upstreamNodes = new ArrayList<>();
        for (UpstreamEntry entry : upstreams) {
            Map<String, Object> node = new LinkedHashMap<>();
            node.put("address", entry.address());
            node.put("protocol", entry.protocol());
            if (entry.psk() != null) {
                // 仅 YIANLINK 条目会携带；非空回写保证 Web 保存后密钥不丢失
                node.put("psk", entry.psk());
            }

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
        filterNode.put("aiDgaEnabled", filter.aiDgaEnabled());
        filterNode.put("aiDgaThreshold", filter.aiDgaThreshold());
        filterNode.put("aiModelVersion", filter.aiModelVersion());
        filterNode.put("aiReportEnabled", filter.aiReportEnabled());
        filterNode.put("aiDgaMode", filter.aiDgaMode().name());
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
        // v1.1.0-Beta3：queryLogPath / retentionHours / storageType 随 JSONL 通道移除；
        // 解析日志保留时长见 storage 节点的 queryLogRetention（SQLite 生效）
        loggingNode.put("queryLogEnabled", logging.queryLogEnabled());
        loggingNode.put("statsRetentionHours", logging.statsRetentionHours());
        loggingNode.put("maxEntries", logging.maxEntries());
        loggingNode.put("bufferSize", logging.bufferSize());
        loggingNode.put("level", logging.level());
        // 审计防删改：合规开启时可选 syslog 转发（host 为空表示关闭）
        loggingNode.put("auditSyslogHost", logging.auditSyslogHost());
        loggingNode.put("auditSyslogPort", logging.auditSyslogPort());
        tree.put("logging", loggingNode);
        Map<String, Object> webNode = new LinkedHashMap<>();
        webNode.put("enabled", web.enabled());
        webNode.put("bindAddress", web.bindAddress());
        webNode.put("port", web.port());
        webNode.put("adminUsername", web.adminUsername());
        webNode.put("adminPassword", web.adminPassword());
        Map<String, Object> webTlsNode = new LinkedHashMap<>();
        webTlsNode.put("certFile", web.tls().certFile());
        webTlsNode.put("keyFile", web.tls().keyFile());
        webTlsNode.put("hstsEnabled", web.tls().hstsEnabled());
        webTlsNode.put("terminatedByProxy", web.tls().terminatedByProxy());
        webTlsNode.put("trustedProxies", new ArrayList<>(web.tls().trustedProxies()));
        webNode.put("tls", webTlsNode);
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
        Map<String, Object> complianceNode = new LinkedHashMap<>();
        complianceNode.put("level2Enabled", compliance.level2Enabled());
        tree.put("compliance", complianceNode);
        return tree;
    }

    /**
     * 等保二级合规统一开关。
     *
     * <p><b>默认关闭</b>：关闭时全部合规能力不启用，行为与历史版本完全一致；
     * 开启后由各组件按本开关切换为等保二级基线（口令策略、登录锁定、管理面
     * TLS 校验、审计留存/防删改、递归 ACL、日志留存等）。</p>
     *
     * <p>开关经 {@code GET/PUT /api/config} 读写，落盘到 config.yaml 的
     * {@code compliance} 段；热更新链路在每次判定时读取当前配置快照，
     * 切换无需重启、不影响在途查询。</p>
     */
    public record ComplianceConfig(boolean level2Enabled) {

        public static ComplianceConfig defaults() {
            return new ComplianceConfig(false);
        }
    }
}