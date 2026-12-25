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

package com.example.dns.proxy;


import com.example.dns.cache.CachingDnsCacheProvider;
import com.example.dns.cache.DnsCache;
import com.example.dns.config.ConfigValidationException;
import com.example.dns.config.DnsConfig;
import com.example.dns.config.DnsConfigManager;

import com.example.dns.config.YiANLinkConfig;
import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.filter.FilterEngine;
import com.example.dns.filter.ReloadableFilterEngine;
import com.example.dns.filter.UserAwareFilterEngine;
import com.example.dns.filter.client.ClientMatcher;
import com.example.dns.filter.client.ClientProfile;
import com.example.dns.filter.parse.RuleParser;
import com.example.dns.filter.rule.FilterRule;
import com.example.dns.filter.rule.FilterRuleGroup;
import com.example.dns.filter.rule.RewriteCycleDetector;
import com.example.dns.filter.rule.RuleGroupType;
import com.example.dns.logging.QueryLogConfig;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.plugin.DnsPlugin;
import com.example.dns.plugin.DnsRequestFilter;
import com.example.dns.plugin.DnsResponseFilter;
import com.example.dns.plugin.PluginContext;
import com.example.dns.plugin.PluginLoader;
import com.example.dns.proxy.concurrent.PredictiveVirtualThreadGuard;
import com.example.dns.proxy.secure.DoHServer;
import com.example.dns.proxy.secure.DoQServer;
import com.example.dns.proxy.secure.DoTServer;
import com.example.dns.proxy.secure.TlsMaterial;
import com.example.dns.proxy.secure.TlsMaterialLoader;

import com.example.dns.proxy.yianlink.YiANLinkServer;
import com.example.dns.upstream.transport.YiANLinkCrypto;
import com.example.dns.upstream.LoadBalanceStrategy;
import com.example.dns.upstream.UpstreamAddressParser;
import com.example.dns.upstream.UpstreamCandidate;
import com.example.dns.upstream.UpstreamConfig;
import com.example.dns.upstream.UpstreamEndpoint;
import com.example.dns.upstream.UpstreamForwarder;
import com.example.dns.upstream.UpstreamProtocol;

import com.example.dns.upstream.selector.SequentialSelector;
import com.example.dns.upstream.routing.DomainRoutingRule;
import com.example.dns.upstream.selector.UpstreamSelector;
import com.example.dns.upstream.scheduler.WeightedUpstreamScheduling;
import com.example.dns.upstream.state.UpstreamStateRegistry;
import com.example.dns.web.RuleService;
import com.example.dns.web.WebAdminServer;
import com.example.dns.web.license.ApiLicenseClient;
import com.example.dns.web.license.ApiRuleSourceManager;
import com.example.dns.web.license.InstanceUuidManager;
import com.example.dns.web.license.LicenseSettingsStore;
import com.example.dns.web.license.TelemetryReporter;
import com.example.dns.web.rulesource.SafeRuleDownloader;
import com.example.dns.web.rulesource.SsrfProtector;
import com.example.dns.zone.LocalZoneResolver;
import com.example.dns.zone.ReloadableZoneManager;
import com.example.dns.zone.ZoneManager;
import com.example.dns.zone.ZoneSnapshot;

import java.io.IOException;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;


import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * DNS 服务正式启动入口：配置加载 → 指标 → 查询日志 → 插件 → 过滤引擎 → 缓存 →
 * 上游转发 → 动态规则 → UDP/TCP 监听 → Web 管理，支持优雅关闭与失败回滚。
 * 管理面（Web）与数据面（DNS）端口分离，管理面故障不影响查询路径。
 */
public final class DnsGatewayApplication implements AutoCloseable {

    public static final int EXIT_OK = 0;
    public static final int EXIT_STARTUP_FAILURE = 1;
    public static final int EXIT_CONFIG_ERROR = 2;
    public static final int EXIT_PORT_IN_USE = 3;

    private static final String[] DEFAULT_CONFIG_FILES = {"config.yaml", "config.yml", "config.json"};

    /** 发行版代号：仅用于横幅等对外展示，pom 版本、jar 文件名与 manifest 保持纯版本号。 */
    static final String RELEASE_CODENAME = "Marhaba";

    /** 发行版代号配套标语：随代号一起更换，仅用于启动横幅展示。 */
    static final String RELEASE_CODENAME_TAGLINE = "Your name lit up my world.";

    /**
     * 全局预测性闸门许可上限（公式中的 {@code MAX_VIRTUAL_THREADS}，装配常量，非配置项）。
     *
     * <p><b>校准记录（版本基线 v1.0.4-Beta1，校准日期 2026-11-22，随 1.0.4 系列 Beta 固化）：</b>
     * 在 {@code -Xmx512m}（堆上限 536870912 B）、Eclipse OpenJ9 VM 21.0.13（{@code gcpolicy:gencon}）
     * 环境下用三组实测反推 {@code dM/dt = a·λ_miss(t) − r·M(t)}：</p>
     * <ul>
     *   <li>实验 A（620 s，4 个完整 120 s 脉冲周期，300 QPS 唯一域名全 miss）：
     *       {@code a = 469 B/miss}（窗口净增长法 {@code (dM/dt)/λ}，r≈0 假设；各周期
     *       549/533/401/392 B/miss），{@code λ_miss 峰值 = 267 /s}，
     *       {@code M_peak = 44.21 MB = 堆上限的 8.6%}，安全裕度
     *       {@code (堆上限−M_peak)/堆上限 = 91.4%}。</li>
     *   <li>实验 B（540 s，含 TTL 过期窗口与命中路径对照）：无 miss 窗口的堆包络
     *       <b>不衰减</b>（斜率 +59635 B/s），过期窗口指数拟合 {@code R² = 0.048}；
     *       命中路径净驻留 ≈ 46 B/hit（14948 次命中仅 +0.66 MB，GC 波动内），
     *       young GC 频率 miss : hit = 1.51 : 0.44 每秒。</li>
     *   <li>实验 C（90 s）：缓存未达 {@code maxEntries} 时 put 路径不回收过期条目，
     *       过期条目常驻——即 {@code r} 在观测窗口内<b>不可辨识</b>
     *       （联合最小二乘 {@code R² = 0.011 ≪ 0.8}，属低置信度）。</li>
     * </ul>
     *
     * <p><b>结论：</b>因 {@code r} 不可辨识，{@code M* = a·λ_miss/r} 发散，
     * {@code N_safe} 无法按稳态方程反解；同时实测 {@code M_peak} 仅占
     * {@code 0.8·堆上限}（409.6 MB）的 10.8%，即 9.27 倍余量，5000 上限在实测负载下
     * <b>未被证伪、不构成内存风险</b>。故数值维持 5000（差异无法计算，按数据不足处理）。</p>
     *
     * <p><b>待补数据（后续校准再评估 N_safe）：</b>
     * ① TTL 过期后带低频查询触发的长衰减窗口（≥600 s）以辨识 r；
     * ② 变 λ 脉冲序列（≥3 档 QPS）以分离 a 与 r（当前 λ 恒定导致共线）；
     * ③ 生产上游延迟（T≈50 ms）下的 Little's Law 换算（本机 mock T=0.154 ms 不可外推）。</p>
     *
     * <p>{@code minSafetyThreshold=1000} 与 {@code maxJerkLimit=16.0} 本次数据不支持调整，保持不变。</p>
     */
    static final int PREDICTIVE_MAX_VIRTUAL_THREADS = 5_000;
    static final int PREDICTIVE_MIN_SAFETY_THRESHOLD = 1_000;
    static final double PREDICTIVE_MAX_JERK_LIMIT = 16.0;
    static final int PREDICTIVE_MIN_PERMITS = 1_000;
    static final int PREDICTIVE_DEAD_BAND = 1;

    private final List<Path> configFiles;
    private final Path ruleFilePath;
    private final long gracePeriodMs;
    private final boolean exitOnShutdown;
    private final AtomicBoolean started = new AtomicBoolean();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final AtomicBoolean restartPending = new AtomicBoolean();
    private final AtomicBoolean shutdownPending = new AtomicBoolean();

    private DnsConfigManager configManager;
    private MetricsRegistry metrics;
    /** 首页性能与质量指标（峰值 QPS / P 分位 / 解析失败），只做采集与展示，不参与调度。 */
    private PerformanceMetrics performanceMetrics;

    /** SQLite 持久化门面（统计/解析日志/操作日志 + 保留期清理）；打开失败时为 null（降级内存）。 */
    private com.example.dns.storage.SqlitePersistenceService sqliteStorage;
    /** MLP 流量趋势预测引擎四件套：小时环形采集器 / 预测服务（PredictionSource 端口）/ 低谷期学习调度器 / labelMax 自适应校准引擎。 */
    private com.example.dns.proxy.predict.TimeSeriesCollector timeSeriesCollector;
    private com.example.dns.proxy.predict.TrafficPredictionService trafficPredictionService;
    private com.example.dns.proxy.predict.MlpRetrainingScheduler mlpRetrainingScheduler;
    private com.example.dns.proxy.predict.CalibrationEngine calibrationEngine;
    private ConnectionsTracker connections;
    /** 连接准入闸门（TCP/DoT/DoH 共享同一实例，全局熔断口径跨协议统一）；Slowloris 防御。 */
    private ConnectionGuard connectionGuard;
    private PredictiveVirtualThreadGuard queryGuard;
    private QueryLogService queryLog;
    private List<DnsPlugin> plugins = List.of();
    private ReloadableFilterEngine filterEngine;
    private FilterReloadCoordinator filterReload;
    private DnsCache cache;
    private UpstreamForwarder forwarder;
    /** 本地 Zone 权威解析管理器：volatile 快照，查询路径无锁。 */
    private ZoneManager zoneManager;
    private WeightedUpstreamScheduling weightedScheduling;
    /** 最近一次成功应用的上游配置对象；用于跳过同一次保存的重复回调。 */
    private DnsConfig lastUpstreamConfig;
    /** 跨热更新的熔断/指标状态表：同一节点复用 UpstreamHealth 与 NodeMetrics。 */
    private final UpstreamStateRegistry upstreamStateRegistry = new UpstreamStateRegistry();
    /** 最近一次成功装配的节点身份序列；用于检测上游增删/重排并自动重置状态。 */
    private List<String> lastUpstreamIdentities = List.of();
    private RuleService ruleService;
    /** 授权设置（API Key / 遥测开关），持久化在 data/license.json。 */
    private LicenseSettingsStore licenseSettings;
    /** 实例设备码（遥测开启时惰性生成，关闭态不创建、既有文件不删）。 */
    private InstanceUuidManager instanceUuid;
    /** 官方 API-Server 客户端。 */
    private ApiLicenseClient licenseClient;
    /** API 源拦截列表管理器：开关、缓存与子树热替换。 */
    private ApiRuleSourceManager apiRuleSources;
    /** 上游拦截源自动更新调度器（开关+周期持久化，本机侧刷新已启用源）。 */
    private com.example.dns.web.license.ApiAutoUpdater apiAutoUpdater;
    /** 客户端遥测上报器（15 分钟周期，默认开启/等保二级默认关，开关热生效）。 */
    private TelemetryReporter telemetryReporter;
    private DnsServerHandler handler;
    private DnsHandlerPipeline pipeline;
    /** AI 疑似 DGA 观察拦截器（仅落盘不拦截）；未启用时为 null。 */
    private com.example.dns.proxy.dga.AiDgaFilterHandler aiDgaFilterHandler;
    /** AI 模型推理引擎共享引用（观察拦截器与热更新器共用；AtomicReference 热替换无锁零等待）。 */
    private java.util.concurrent.atomic.AtomicReference<com.example.dns.proxy.dga.CnnInferenceEngine> aiEngineRef;
    /** AI 模型热更新器（启动异步检查 + 每 24h）；未启用时为 null。 */
    private com.example.dns.proxy.dga.AiModelUpdater aiModelUpdater;
    /** AI 拦截白名单拉取器（无版本热更，命中域名降噪豁免于 DGA 观察）。 */
    private com.example.dns.proxy.dga.AiAllowlistUpdater aiAllowlistUpdater;
    /** AI 疑似威胁云端众包上报器（filter.aiReportEnabled，默认关；有界队列异步批报）。 */
    private com.example.dns.proxy.dga.AiThreatReporter aiThreatReporter;
    /** P1-13 运维告警检测引擎（解析异常/上游失败/SOA 到期；后台虚拟线程旁路，仅合规开启时检测）。 */
    private com.example.dns.proxy.alerts.OperationsAlertService operationsAlertService;
    /** P1-15 UDP 按源 IP 限速器（单例共享，热重建不丢桶状态；null=未启用）。 */
    private com.example.dns.proxy.concurrent.PerIpRateLimiter udpRateLimiter;

    /** 上报门槛未满足的最近一次原因（相同原因不重复 WARN，原因变化即再告警）。 */
    private String aiReportGateReason;
    private DnsConfig appliedConfig;
    private UdpDnsProxyServer udpServer;
    private TcpDnsProxyServer tcpServer;
    private TlsMaterial tlsMaterial;
    private DoTServer dotServer;
    private DoHServer dohServer;
    private DoQServer doqServer;
    private YiANLinkServer yianLinkServer;
    private WebAdminServer webAdmin;

    private DnsGatewayApplication(Builder builder) {
        this.configFiles = List.copyOf(builder.configFiles);
        this.ruleFilePath = builder.ruleFilePath;
        this.gracePeriodMs = builder.gracePeriodMs;
        this.exitOnShutdown = builder.exitOnShutdown;
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * 完整启动时序：
     * 1 配置加载校验 → 2 指标 → 3 查询日志 → 4 插件装载与启动 →
     * 5 动态规则服务 → 6 过滤引擎（静态名单+动态规则） → 7 缓存 →
     * 8 上游转发器 → 8.1 域名分流 → 8.2 本地 Zone → 9 查询流水线 → 10 UDP/TCP 监听 →
     * 11 安全传输（DoT/DoH/DoQ，按配置启用） → 12 Web 管理。
     * 任一环节失败：已启动组件按逆序回滚关闭后抛出。
     */
    public synchronized void start() throws ConfigValidationException, GatewayStartupException {
        if (started.get()) {
            throw new IllegalStateException("DNS 服务已启动");
        }
        try {
            // 1. 配置加载：分层合并 + 强校验，失败抛出（调用方决定退出策略）
            configManager = DnsConfigManager.fromFiles(configFiles.toArray(Path[]::new));
            Path persistFile = configFiles.isEmpty()
                    ? AppPaths.jarDirectory().resolve("config.yaml")
                    : configFiles.get(0);
            configManager.persistTo(persistFile);
            DnsConfig config = configManager.load();
            // 管理员明文密码 → 加盐哈希自动迁移并写回 config.yaml（+ 文件权限 600）
            configManager.migrateAdminPassword();


            // 2. 指标采集 + 各传输协议活跃连接追踪
            metrics = new InMemoryMetricsRegistry();
            performanceMetrics = new PerformanceMetrics();
            connections = new ConnectionsTracker();
            // 连接准入闸门（Slowloris/连接耗尽防御）：单 IP ≤50、全局 ≤10000，
            // TCP/DoT/DoH 三个入口共享同一实例（拒绝与强杀指标跨协议统一）
            connectionGuard = new ConnectionGuard(metrics);

            // 2.1 全局预测性虚拟线程闸门：UDP/DoT/DoH/DoQ 的“每查询一条虚拟线程”
            //     共享同一许可池；TCP/YiANLink 是每连接一条线程，不纳入按查询准入。
            //     backlogSupplier 当前恒为 0：UDP receive 后立即提交，无用户态待处理队列；
            //     若后续引入有界接收队列，替换为 queue::size 即可。
            queryGuard = new PredictiveVirtualThreadGuard(
                    PREDICTIVE_MAX_VIRTUAL_THREADS,
                    PREDICTIVE_MIN_SAFETY_THRESHOLD,
                    PREDICTIVE_MAX_JERK_LIMIT,
                    PREDICTIVE_MAX_VIRTUAL_THREADS,
                    PREDICTIVE_MIN_PERMITS,
                    PREDICTIVE_DEAD_BAND,
                    () -> 0);

            // 2.5 SQLite 持久化：建库建表（WAL、自动 DDL）+ 重启统计恢复；失败仅降级不阻断
            initSqlitePersistence(config);

            // 2.6 MLP 流量趋势预测引擎：小时环形采集 + 整点推理落库 + 低谷期在线学习
            //     （AtomicReference 热替换权重，主查询链路无锁零参与）；
            //     任一初始化失败仅 WARN 降级——预测 API 503，不影响 DNS 解析与其他组件
            initTrafficPrediction();

            // 3. 查询日志：文件存储不可用时降级为内存模式，不阻断启动
            initQueryLog(config);

            // 4. 插件扩展点：classpath + plugins/ 目录 ServiceLoader 装载；
            //    单个插件启动失败仅告警跳过，不阻断整体
            plugins = loadPlugins(config);

            // 5. 动态规则服务（Web 管理端写入，TSV 持久化）；未显式指定时落 dataDir/filters 下
            Path rulesPath = ruleFilePath != null ? ruleFilePath
                    : AppPaths.resolveDataDir(config.storage().dataDir())
                    .resolve("filters").resolve("user-rules.tsv");
            ruleService = new RuleService(rulesPath);

            // 5.5 授权与 API 源：API Key 设置持久化 + 源拦截列表（下载/解析/子树热替换）
            Path licenseDir = AppPaths.resolveDataDir(config.storage().dataDir());
            licenseSettings = new LicenseSettingsStore(licenseDir,
                    () -> configManager.current().compliance().level2Enabled());
            // 设备码仅遥测开启时惰性生成（优先硬件指纹 SHA-256，容器随机 UUID 兜底，
            // 落盘 data/instance.uuid）；关闭态不创建实例、不生成文件，既有文件不删除
            instanceUuid = null;
            licenseClient = new ApiLicenseClient();
            SafeRuleDownloader ruleDownloader = new SafeRuleDownloader(new SsrfProtector());
            apiRuleSources = ApiRuleSourceManager.open(licenseDir.resolve("rules"),
                    ruleDownloader::fetch);

            // 5.6 遥测上报器：每 15 分钟周期上报，仅受 data/license.json 的 telemetryEnabled
            //     控制（社区版默认开、等保二级默认关；首次登录明确告知，一键关闭热生效）。
            //     首次延迟一个周期；关闭态不生成设备码、不读指标快照、不构造载荷、不发请求。
            //     指标口径与仪表盘一致：dns.query.total / dns.query.blocked 计数器 +
            //     PerformanceSnapshot.lifetimePeakQps + 最近窗口延迟 P50/P95/P99/P999。
            telemetryReporter = new TelemetryReporter(licenseClient, licenseSettings,
                    () -> {
                        if (instanceUuid == null) {
                            instanceUuid = new InstanceUuidManager(licenseDir);
                        }
                        return instanceUuid;
                    },
                    () -> {
                        var perf = performanceMetrics == null ? null : performanceMetrics.snapshot();
                        var overall = perf == null ? null : perf.latency().overall();
                        return new TelemetryReporter.Snapshot(
                                metrics.getCounterValue("dns.query.total"),
                                metrics.getCounterValue("dns.query.blocked"),
                                perf == null ? 0d : perf.lifetimePeakQps(),
                                overall == null ? 0d : overall.p50Ms(),
                                overall == null ? 0d : overall.p95Ms(),
                                overall == null ? 0d : overall.p99Ms(),
                                overall == null ? 0d : overall.p999Ms());
                    },
                    buildVersion());
            telemetryReporter.start();

            // 6. 过滤引擎：全局/客户端名单 + 动态规则（本地文本 + 远程下载快照）；
            //    ReloadableFilterEngine 内部 AtomicReference，规则变更在旁路线程原子替换
            filterEngine = new ReloadableFilterEngine(buildFilterEngine(config, ruleService));
            List<Path> watchedConfigs = new ArrayList<>(configFiles);
            if (!watchedConfigs.contains(persistFile)) {
                watchedConfigs.add(persistFile);
            }
            filterReload = new FilterReloadCoordinator(configManager, watchedConfigs,
                    ruleService, filterEngine, cfg -> buildFilterEngine(cfg, ruleService));
            filterReload.start();
            if (sqliteStorage != null) {
                filterReload.setRuntimeLog(sqliteStorage.runtimeLog());
            }
            ruleService.onChange(() -> filterReload.requestRebuild("rules-changed"));
            // API 源开关/下载完成后走旁路重建：查询线程始终读旧快照，原子 swap 生效
            apiRuleSources.onChange(
                    () -> filterReload.requestRebuild("api-rule-sources-changed"));
            // 5.7 上游拦截源自动更新（开关+1/7/30/90/180天，本机侧）：周期同步目录后
            // 逐已启用源重走下载-编译-热替换；策略落盘 data/license 同目录
            apiAutoUpdater = new com.example.dns.web.license.ApiAutoUpdater(
                    licenseDir.resolve("api-auto-update.tsv"),
                    licenseSettings, licenseClient, apiRuleSources);
            apiAutoUpdater.start();
            // 覆盖 RuleService 构造期已完成的远程缓存加载/快速下载竞态
            filterReload.requestRebuild("startup");

            // 7. 缓存（enabled=false 时为 null，流水线自动跳过）
            cache = initCache(config.cache());

            // 8. 上游转发器：上游全部不可达不影响启动，运行期由 failover/熔断兜底
            ForwarderBundle forwarderBundle = buildForwarder(
                    config.upstreams(), config.upstream().strategy(), metrics);
            forwarder = forwarderBundle.forwarder();
            weightedScheduling = forwarderBundle.scheduling();
            lastUpstreamConfig = config;
            lastUpstreamIdentities = forwarderBundle.identities();
            if (weightedScheduling != null) {
                weightedScheduling.start();
            }

            // 8.1 域名分流（Split DNS）：按配置构建倒序后缀匹配树；
            //     后台构建完成后 AtomicReference 原子切换，查询路径无锁
            applyDomainRouting(config);

            // 8.2 本地 Zone 权威解析：扫描 <dataDir>/zones 下的 default 与网段视图；
            //     启动时同步构建快照，运行期由 dns-zone-watcher 旁路重载，
            //     查询路径仅一次 volatile 读，命中后不再进入分流/上游。
            zoneManager = new ReloadableZoneManager(
                    AppPaths.resolveDataDir(config.storage().dataDir()).resolve("zones"));
            zoneManager.reload();
            zoneManager.startWatching();

            // 8.3 AI 疑似 DGA 观察引擎（绝不拦截；仅 filter.aiDgaEnabled=true 且 SQLite 可用时启用）
            aiDgaFilterHandler = initAiDgaDetection(config);

            // 9. 查询流水线 + 编解码 + 消息处理器
            pipeline = new DnsHandlerPipeline(filterEngine, cache, forwarder,
                    PluginLoader.ofType(plugins, DnsRequestFilter.class),
                    PluginLoader.ofType(plugins, DnsResponseFilter.class),
                    queryLog, metrics);
            pipeline.setZoneResolver(new LocalZoneResolver(zoneManager));
            // 阶段二受信路由短路：注入域名分流匹配树供应器，Split DNS 命中的未知流量
            // 直连指定上游、跳过 AI 检测（转发器重建/规则热更后 Supplier 取当前树）
            pipeline.setDomainMatcherSupplier(forwarder::domainMatcher);
            // 全局递归开关：未命中本地 Zone 时是否作为递归服务器对外提供外部解析；
            // RA 位最终在 pipeline.finish() 出口按本开关与 Zone 命中情况统一校准
            pipeline.setRecursionEnabled(config.server().recursionEnabled());
            // P0-6 递归 ACL：仅合规开启时启用；空 allowRecursion 在合规下按全部拒绝
            applyRecursionAcl(config);
            if (aiDgaFilterHandler != null) {
                pipeline.setAiDgaHandler(aiDgaFilterHandler);
            }
            // 慢日志/错误日志：SQLite 启用时注入；热路径只做阈值判断 + 非阻塞入队
            if (sqliteStorage != null) {
                pipeline.setSlowLogService(sqliteStorage.slowLog());
                pipeline.setErrorLogService(sqliteStorage.errorLog());
            }
            handler = new DnsServerHandler(new DnsjavaCodec(), pipeline, performanceMetrics);
            if (sqliteStorage != null) {
                handler.setErrorLogService(sqliteStorage.errorLog());
            }

            // 10. UDP/TCP 监听：端口占用快速失败并给出指引；
            //     ipv6Enabled 时统一走 ServerConfig.listenBindAddress() 换算实际监听地址
            DnsConfig.ServerConfig server = config.server();
            warnIpv6BindMismatch(server);
            if (server.udpEnabled()) {
                udpServer = new UdpDnsProxyServer(
                        serverListenAddress(server, server.udpPort()), handler,
                        queryGuard);
                // P1-15：按源 IP 限速器注入（单例共享；关闭态 tryAcquire 首行短路
                // =零桶读写零计数，热路径判定不进入）
                udpServer.setRateLimiter(udpRateLimiter());
                try {
                    udpServer.start();
                } catch (IOException e) {
                    throw new PortInUseException("UDP", server.udpPort(), e);
                }
            }
            if (server.tcpPort() > 0) {
                tcpServer = new TcpDnsProxyServer(
                        serverListenAddress(server, server.tcpPort()),
                        handler, connections, server.maxRequestTime(), connectionGuard);
                try {
                    tcpServer.start();
                } catch (IOException e) {
                    throw new PortInUseException("TCP", server.tcpPort(), e);
                }
            }

            // 11. 安全传输：DoT/DoH/DoQ 按配置启用；三协议任一启用时加载一次证书共享
            initSecureTransports(config, handler);

            // 11.1 YiAN-Link 私有传输：只解密/加密搬运 DNS 报文，业务交给 handler
            initYiANLink(config, handler);

            // 11.1 运行期热更新监听：上游/缓存即时生效，协议监听热启停
            appliedConfig = config;
            configManager.addListener("upstreams", (section, cfg) -> applyUpstreams(cfg));
            configManager.addListener("upstream", (section, cfg) -> applyUpstreams(cfg));
            configManager.addListener("domainRouting", (section, cfg) -> applyDomainRouting(cfg));
            configManager.addListener("cache", (section, cfg) -> applyCache(cfg));
            configManager.addListener("server", (section, cfg) -> applyServer(cfg));
            // P0-6：合规开关热切换立即启用/关闭递归 ACL，无需重启
            configManager.addListener("compliance", (section, cfg) -> applyRecursionAcl(cfg));
            configManager.addListener("filter", (section, cfg) -> {
                if (filterReload != null) {
                    filterReload.requestRebuild("config.filter");
                }
                applyAiDga(cfg);
            });

            // 12. Web 管理面：独立端口独立线程池，enabled=false 时不启动
            initWebAdmin(config);

            // 12.5 P1-13 运维告警检测引擎：后台虚拟线程周期检测三类异常信号
            //     （解析异常/上游失败/SOA 到期），数据全部来自既有无锁读面——
            //     查询主链路零侵入；level2=false 时每轮直接短路（不检测/不上报/
            //     不建基线，热开关安全），告警留痕走 AuditLogService 既有异步链
            if (metrics instanceof InMemoryMetricsRegistry alertRegistry) {
                operationsAlertService = new com.example.dns.proxy.alerts
                        .OperationsAlertService(alertRegistry, performanceMetrics,
                        zoneManager,
                        sqliteStorage == null ? null : sqliteStorage.auditLog(),
                        () -> configManager.current().compliance().level2Enabled());
                operationsAlertService.start();
            }

            started.set(true);
            printBanner(config);
            // 运行日志：记录一次启动轨迹（监听端口 + Zone 热更新状态）
            recordStartupTrace(config);
        } catch (ConfigValidationException | RuntimeException e) {
            close();
            throw e;
        } catch (IOException e) {
            close();
            throw new GatewayStartupException("启动失败（配置读取错误）: " + e.getMessage(), e);
        }
    }

    /**
     * 记录一条启动运行日志：监听端口 + Zone 热更新状态，供「综合日志 → 运行日志」追溯。
     * 只包含标量文本，经有界队列异步落盘，不影响启动耗时。
     *
     * @param config 已生效配置
     */
    private void recordStartupTrace(DnsConfig config) {
        if (sqliteStorage == null) {
            return;
        }
        DnsConfig.ServerConfig server = config.server();
        String ports = "udp=" + (server.udpEnabled() ? server.udpPort() : "off")
                + ", tcp=" + (server.tcpPort() > 0 ? server.tcpPort() : "off")
                + ", dot=" + (server.dot().enabled() ? server.dot().port() : "off")
                + ", doh=" + (server.doh().enabled() ? server.doh().port() : "off")
                + ", doq=" + (server.doq().enabled() ? server.doq().port() : "off")
                + ", web=" + (config.web().enabled() ? config.web().port() : "off");
        String zoneState = zoneManager != null && zoneManager.watching()
                ? "热更新已启用" : "热更新未启用";
        sqliteStorage.runtimeLog().info("SERVICE_STARTED",
                "DNS 网关启动完成；监听 " + ports + "；Zone " + zoneState);
    }

    /**
     * 优雅关闭（幂等，逆序于启动）：
     * 停 Web 管理面 → 停 DoQ/DoH/DoT（安全传输） → 停 UDP/TCP（不再接受新查询） →
     * 等待在途查询 → 停插件 → 关上游转发器 → 排空查询日志落盘。
     */
    @Override
    public synchronized void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        if (sqliteStorage != null) {
            sqliteStorage.runtimeLog().info("SERVICE_STOPPING", "收到关闭请求，开始优雅停止");
        }
        if (aiModelUpdater != null) {
            try {
                aiModelUpdater.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 AI 模型热更新器失败: " + e.getMessage());
            }
            aiModelUpdater = null;
        }
        if (aiAllowlistUpdater != null) {
            try {
                aiAllowlistUpdater.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 AI 白名单拉取器失败: " + e.getMessage());
            }
            aiAllowlistUpdater = null;
        }
        if (aiThreatReporter != null) {
            try {
                aiThreatReporter.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 AI 威胁上报器失败: " + e.getMessage());
            }
            aiThreatReporter = null;
        }
        // 逆序关闭：告警检测引擎（12.5 启动）先于 Web 管理面停止
        if (operationsAlertService != null) {
            try {
                operationsAlertService.close();
            } catch (RuntimeException ignored) {
                // 后台线程停止失败不影响其余回滚
            }
            operationsAlertService = null;
        }
        if (webAdmin != null) {
            try {
                webAdmin.stop();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 Web 管理端失败: " + e.getMessage());
            }
        }
        // 先停预测引擎三线程（含后台 DB 写），SQLite 连接随后释放（逆序回滚约定）
        closeTrafficPrediction();
        if (filterReload != null) {
            try {
                filterReload.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭过滤热更新协调器失败: " + e.getMessage());
            }
            filterReload = null;
        }
        if (telemetryReporter != null) {
            try {
                telemetryReporter.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭遥测上报器失败: " + e.getMessage());
            }
            telemetryReporter = null;
        }
        if (apiAutoUpdater != null) {
            try {
                apiAutoUpdater.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭上游拦截源自动更新器失败: " + e.getMessage());
            }
            apiAutoUpdater = null;
        }
        if (apiRuleSources != null) {
            try {
                apiRuleSources.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 API 源管理器失败: " + e.getMessage());
            }
            apiRuleSources = null;
        }
        if (ruleService != null) {
            try {
                ruleService.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭规则服务失败: " + e.getMessage());
            }
            ruleService = null;
        }
        if (doqServer != null) {
            try {
                doqServer.stop();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 DoQ 监听失败: " + e.getMessage());
            }
        }
        if (dohServer != null) {
            try {
                dohServer.stop();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 DoH 监听失败: " + e.getMessage());
            }
        }
        if (dotServer != null) {
            try {
                dotServer.stop();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 DoT 监听失败: " + e.getMessage());
            }
        }
        if (yianLinkServer != null) {
            try {
                yianLinkServer.stop();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 YiAN-Link 监听失败: " + e.getMessage());
            }
            yianLinkServer = null;
        }
        if (udpServer != null) {
            try {
                udpServer.stop();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 UDP 监听失败: " + e.getMessage());
            }
        }
        if (tcpServer != null) {
            try {
                tcpServer.stop();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 TCP 监听失败: " + e.getMessage());
            }
        }
        if (queryGuard != null) {
            try {
                // 所有数据面监听已停止，关闭全局闸门采样器；在途任务仍会正常归还许可。
                queryGuard.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭预测性虚拟线程闸门失败: " + e.getMessage());
            }
        }
        if (zoneManager != null) {
            try {
                // 只停止目录监听；快照仍可供 grace 期内的在途查询读取
                zoneManager.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭本地 Zone 管理器失败: " + e.getMessage());
            }
            zoneManager = null;
        }
        if (gracePeriodMs > 0 && started.get()) {
            try {
                Thread.sleep(gracePeriodMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        try {
            PluginLoader.stopAll(plugins);
        } catch (RuntimeException e) {
            System.err.println("[WARN] 停止插件失败: " + e.getMessage());
        }
        if (forwarder != null) {
            try {
                forwarder.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭上游转发器失败: " + e.getMessage());
            }
        }
        if (weightedScheduling != null) {
            try {
                // 转发器已停止接收查询，再关闭动态权重采样线程（逆序释放）
                weightedScheduling.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭动态权重调度器失败: " + e.getMessage());
            }
        }
        if (queryLog != null) {
            try {
                queryLog.close();
            } catch (Exception e) {
                System.err.println("[WARN] 关闭查询日志失败: " + e.getMessage());
            }
        }
        if (sqliteStorage != null) {
            try {
                // 有序排空：queryLog 队列（幂等重入）→ 操作日志队列 → 最终统计快照 → 断连
                sqliteStorage.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 关闭 SQLite 持久化失败: " + e.getMessage());
            }
            sqliteStorage = null;
        }
        if (started.get()) {
            System.out.println("DNS 服务已优雅关闭");
        }
        started.set(false);
    }

    /**
     * Web“重启服务”入口：先返回 API 响应，再在旁路虚拟线程关闭并重新装配全部组件。
     * 重启会重新读取配置文件、重新绑定端口；期间 DNS 有短暂中断。
     */
    public void requestRestart() {
        if (!started.get() || !restartPending.compareAndSet(false, true)) {
            return;
        }
        Thread.ofVirtual().name("dns-gateway-restart", 0).start(() -> {
            try {
                Thread.sleep(300);
                synchronized (this) {
                    close();
                    closed.set(false);
                    start();
                }
                System.out.println("[HOT] DNS 服务重启完成");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                System.err.println("[WARN] DNS 服务重启失败: " + e.getMessage());
            } finally {
                restartPending.set(false);
            }
        });
    }

    /** 同步重启（测试/嵌入调用）；Web API 使用 {@link #requestRestart()} 异步入口。 */
    public synchronized void restart() throws ConfigValidationException, GatewayStartupException {
        if (!started.get()) {
            throw new IllegalStateException("DNS 服务未启动，无法重启");
        }
        close();
        closed.set(false);
        start();
    }

    /** Web“关闭服务”入口：先返回 API 响应，再优雅关闭；main 模式下关闭后退出 JVM。 */
    public void requestShutdown() {
        if (!shutdownPending.compareAndSet(false, true)) {
            return;
        }
        Thread.ofVirtual().name("dns-gateway-shutdown-request", 0).start(() -> {
            try {
                Thread.sleep(300);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            close();
            if (exitOnShutdown) {
                System.exit(0);
            }
        });
    }

    public DnsConfigManager configManager() {
        return configManager;
    }

    public MetricsRegistry metrics() {
        return metrics;
    }

    /** 首页性能指标采集器；启动后非 null。 */
    public PerformanceMetrics performanceMetrics() {
        return performanceMetrics;
    }

    public QueryLogService queryLog() {
        return queryLog;
    }

    public List<DnsPlugin> plugins() {
        return plugins;
    }

    public RuleService ruleService() {
        return ruleService;
    }

    public UdpDnsProxyServer udpServer() {
        return udpServer;
    }

    public TcpDnsProxyServer tcpServer() {
        return tcpServer;
    }

    public DoTServer dotServer() {
        return dotServer;
    }

    public DoHServer dohServer() {
        return dohServer;
    }

    public DoQServer doqServer() {
        return doqServer;
    }

    public YiANLinkServer yianLinkServer() {
        return yianLinkServer;
    }

    public WebAdminServer webAdmin() {
        return webAdmin;
    }

    /** AI 模型热更新器（AI Engine 关闭/加载失败为 null，管理端判空退化）。 */
    public com.example.dns.proxy.dga.AiModelUpdater aiModelUpdater() {
        return aiModelUpdater;
    }

    /** AI 拦截白名单拉取器（未启用为 null）。 */
    public com.example.dns.proxy.dga.AiAllowlistUpdater aiAllowlistUpdater() {
        return aiAllowlistUpdater;
    }

    /**
     * AI Engine 运行态快照（{@code AiEngineFacade} lambda 消费，web-admin
     * {@code GET /api/v1/ai/engine/status} 数据源）。
     *
     * <p>字段口径：{@code available}=更新器已装配；{@code engineEnabled}/
     * {@code threshold} 取观察拦截器实时状态；{@code pinnedVersion} 为配置生效
     * 偏好（auto 或指定版本）；{@code localModelVersion} 为当前加载版本；
     * {@code allowlistCount}/{@code allowlistLastSyncAt} 为白名单条目数与
     * 最近同步时刻（设置页“白名单条目数”列）。</p>
     *
     * <p><b>防伪红线</b>：{@code modelVersion}/{@code accuracy}/
     * {@code trainSamples}/{@code releaseDate} 仅在更新器已装配且本地模型
     * 成功加载（{@code ai-model-meta.json} 可读）时返回真实元数据；未装配或
     * 未加载一律 {@code ""}/{@code null}，<b>绝不返回任何硬编码默认指标</b>。</p>
     */
    java.util.Map<String, Object> aiEngineStatus() {
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<>();
        boolean assembled = aiModelUpdater != null;
        boolean loaded = assembled && aiModelUpdater.localVersion() != null;
        out.put("available", assembled);
        out.put("engineEnabled", aiDgaFilterHandler != null && aiDgaFilterHandler.enabled());
        out.put("threshold", aiDgaFilterHandler == null ? 0.90 : aiDgaFilterHandler.threshold());
        out.put("pinnedVersion", assembled ? aiModelUpdater.pinnedVersion() : "auto");
        out.put("localModelVersion",
                loaded ? aiModelUpdater.localVersion() : "");
        // —— 真实元数据（仅加载成功才给值；未装配/未加载 null 或空串） ——
        out.put("modelVersion", loaded ? aiModelUpdater.localVersion() : "");
        com.example.dns.proxy.dga.AiModelMeta meta =
                loaded ? aiModelUpdater.localMeta() : null;
        out.put("accuracy", meta == null ? null : meta.accuracy());
        out.put("trainSamples", meta == null ? null : meta.trainSamples());
        out.put("releaseDate", meta == null ? "" : (meta.releaseDate() == null ? "" : meta.releaseDate()));
        out.put("allowlistCount",
                aiAllowlistUpdater == null ? 0 : aiAllowlistUpdater.entryCount());
        out.put("allowlistLastSyncAt",
                aiAllowlistUpdater == null || aiAllowlistUpdater.lastSyncAt() == null
                        ? "" : aiAllowlistUpdater.lastSyncAt());
        return out;
    }

    public boolean isStarted() {
        return started.get() && !closed.get();
    }

    /**
     * 全局预测性虚拟线程闸门（UDP/DoT/DoH/DoQ 共享）。
     *
     * @return 启动后非 null；关闭后仍可读取其最终统计与快照
     */
    public PredictiveVirtualThreadGuard queryGuard() {
        return queryGuard;
    }

    /** 上游转发器（含域名分流匹配树），供观测与集成测试读取运行状态。 */
    public UpstreamForwarder forwarder() {
        return forwarder;
    }

    /**
     * 查询日志装配（v1.1.0-Beta3 起 SQLite 为唯一持久化通道）。
     * <p>
     * <b>配置弃用逻辑：</b>旧 JSONL 通道字段（{@code logging.queryLogPath}、
     * {@code logging.storageType}、{@code logging.retentionHours}、
     * {@code logging.retentionDays}）已从内存模型删除——残留于配置文件时
     * 映射层静默忽略、校验不报错；本方法检测到残留后输出
     * {@code [INFO] 已弃用 JSONL 日志通道，统一使用 SQLite 持久化}
     * 并列明被忽略的键，供用户手工清理。
     * <p>
     * 解析日志保留时长统一来自 {@code storage.queryLogRetention}（SQLite 生效）。
     * SQLite 未启用（打开失败）时降级为纯内存模式：环形缓冲仅供查看，重启即清空。
     * DNS 查询热路径依旧零 SQLite 接触——所有写入由 querylog-writer 后台线程完成；
     * 启动时 {@code bootstrap} 从 query_logs 表回填最近日志保证页面连续。
     */
    private void initQueryLog(DnsConfig config) {
        DnsConfig.LoggingConfig logging = config.logging();
        List<String> deprecated = configManager == null
                ? List.of() : configManager.deprecatedLoggingKeys();
        if (deprecated.isEmpty()) {
            System.out.println("[INFO] 已弃用 JSONL 日志通道，统一使用 SQLite 持久化");
        } else {
            System.out.println("[INFO] 已弃用 JSONL 日志通道，统一使用 SQLite 持久化"
                    + "（检测到残留配置已静默忽略: " + String.join(", ", deprecated) + "）");
        }
        if (!logging.queryLogEnabled()) {
            return;
        }
        QueryLogConfig queryLogConfig = new QueryLogConfig(true,
                logging.maxEntries(), logging.bufferSize(), logging.statsRetentionHours());
        if (sqliteStorage != null) {
            queryLog = QueryLogService.create(queryLogConfig, sqliteStorage.queryLogStore());
            sqliteStorage.attachQueryLog(queryLog);
            try {
                queryLog.bootstrap(sqliteStorage.queryLogStore()
                        .loadRecent(logging.maxEntries()));
            } catch (IOException e) {
                System.err.println("[WARN] 查询日志重启回填失败（不影响启动）: " + e.getMessage());
            }
        } else {
            System.err.println("[WARN] SQLite 持久化不可用，查询日志为纯内存模式（重启即清空）");
            queryLog = QueryLogService.inMemory(logging.maxEntries());
        }
    }

    /**
     * SQLite 持久化装配（start 第 2.5 步）：打开 {@code <dataDir>/yiandns.db}
     * （不存在则自动创建 + WAL + 建表建索引），三张表保留时长分别来自
     * {@code storage.statisticsRetention / queryLogRetention / auditLogRetention}；
     * 统计快照采集与恢复回调绑定到本进程的指标组件。
     * 任何失败仅告警并置 null——系统退化为纯内存行为（重启即清空），不阻断启动。
     */
    private void initSqlitePersistence(DnsConfig config) {
        DnsConfig.StorageConfig storage = config.storage();
        Path dbFile = AppPaths.resolveDataDir(storage.dataDir()).resolve("yiandns.db");
        try {
            sqliteStorage = com.example.dns.storage.SqlitePersistenceService.builder()
                    .dbFile(dbFile)
                    .statisticsRetentionMillis(com.example.dns.config.RetentionMillis
                            .parseOrDefault(storage.statisticsRetention(),
                                    DnsConfig.StorageConfig.DEFAULT_STATISTICS_RETENTION))
                    .queryLogRetentionMillis(com.example.dns.config.RetentionMillis
                            .parseOrDefault(storage.queryLogRetention(),
                                    DnsConfig.StorageConfig.DEFAULT_QUERY_LOG_RETENTION))
                    // 访问日志留存动态阈值：每次清理/querylog-writer purge 读取当前配置
                    //（合规开关热切换无需重启；不触碰 DNS 查询热路径）
                    .queryLogRetentionMillisSupplier(() -> com.example.dns.config.RetentionMillis
                            .parseOrDefault(configManager.current().storage().queryLogRetention(),
                                    DnsConfig.StorageConfig.DEFAULT_QUERY_LOG_RETENTION))
                    .auditLogRetentionMillis(com.example.dns.config.RetentionMillis
                            .parseOrDefault(storage.auditLogRetention(),
                                    DnsConfig.StorageConfig.DEFAULT_AUDIT_LOG_RETENTION))
                    // 审计留存动态阈值：每次清理读取当前配置（合规开关热切换无需重启；
                    // 仅在 sqlite-retention-cleaner 每小时任务上调用，不触碰 DNS 查询热路径）
                    .auditLogRetentionMillisSupplier(() -> com.example.dns.config.RetentionMillis
                            .parseOrDefault(configManager.current().storage().auditLogRetention(),
                                    DnsConfig.StorageConfig.DEFAULT_AUDIT_LOG_RETENTION))
                    // P0-5 审计防删改：合规开关与 syslog 配置均按当前配置快照读取，热切换无需重启
                    .complianceEnabledSupplier(
                            () -> configManager.current().compliance().level2Enabled())
                    .loggingConfigSupplier(() -> configManager.current().logging())
                    .statsCollector(this::collectStatsSnapshot)
                    .statsRestorer(this::applyStatsSnapshot)
                    // 审计 VIP 通道丢弃回调 → 指标注册表 dns.audit.dropped_total：
                    // 等保合规要求审计丢弃必须可感知、可告警（每丢弃一条回调一次，计数器 +1）
                    .auditDropListener(total -> {
                        if (metrics != null) {
                            metrics.incrementCounter("dns.audit.dropped_total");
                        }
                    })
                    .open();
        } catch (IOException | java.sql.SQLException e) {
            System.err.println("[WARN] SQLite 持久化未启用（查询日志降级为纯内存）: " + e.getMessage());
            sqliteStorage = null;
            return;
        }
        try {
            int restored = sqliteStorage.restoreStatistics();
            if (restored > 0) {
                System.out.println("已从 SQLite 恢复 " + restored + " 项持久化统计数据: " + dbFile);
            }
        } catch (java.sql.SQLException e) {
            System.err.println("[WARN] SQLite 统计恢复失败（新进程从零累计）: " + e.getMessage());
        }
    }

    /**
     * AI 疑似 DGA 观察引擎装配（<b>绝不拦截，只落盘观察</b>）。
     *
     * <p>启用条件：{@code filter.aiDgaEnabled=true} 且 SQLite 可用（否则无落盘通道，直接跳过）。
     * 模型加载失败仅降级为不启用，绝不阻断网关启动。</p>
     *
     * <p><b>纯云端下发（v1.1.5-Beta2）</b>：jar 不再内置模型权重。无本地缓存时以
     * <b>空引擎</b>照常挂载 handler/热更新器/白名单/上报链——AI 检测对查询安全放行，
     * {@link com.example.dns.proxy.dga.AiModelUpdater} 从云端命中并热装载后自动生效，
     * 全程免重启（修复旧链路「无内置模型 → 不挂载 → updater 永不启动 → 永远取不到」死锁）。</p>
     *
     * @param config 当前配置
     * @return 观察拦截器；不满足条件或挂载失败返回 null
     */
    private com.example.dns.proxy.dga.AiDgaFilterHandler initAiDgaDetection(DnsConfig config) {
        DnsConfig.FilterConfig filter = config.filter();
        if (!filter.aiDgaEnabled()) {
            if (filter.aiReportEnabled()) {
                warnAiReportGate("filter.aiReportEnabled=true 依赖 filter.aiDgaEnabled=true"
                        + "（上报样本来自 DGA 高危判定链），当前 aiDgaEnabled=false");
            }
            return null;
        }
        if (sqliteStorage == null) {
            System.err.println("[WARN] AI 疑似 DGA 检测已开启，但 SQLite 未启用，观察日志无处落盘，跳过挂载");
            if (filter.aiReportEnabled()) {
                warnAiReportGate("SQLite 未启用导致 DGA 观察链未挂载，云端上报同链路不启用");
            }
            return null;
        }
        try {
            java.nio.file.Path aiDir =
                    AppPaths.resolveDataDir(config.storage().dataDir()).resolve("ai");
            java.util.concurrent.atomic.AtomicReference<com.example.dns.proxy.dga.CnnInferenceEngine>
                    engineRef;
            try {
                com.example.dns.proxy.dga.CnnModel model = loadLocalOrCachedModel(aiDir);
                engineRef = new java.util.concurrent.atomic.AtomicReference<>(
                        new com.example.dns.proxy.dga.CnnInferenceEngine(model));
            } catch (java.io.IOException | RuntimeException e) {
                // 空引擎挂载：inspect 判空即安全放行，云端命中后热生效
                engineRef = new java.util.concurrent.atomic.AtomicReference<>(null);
                System.err.println("[WARN] AI Engine 暂无可用模型（" + e.getMessage()
                        + "）；绑定 API Key 后由云端下发自动热装载，装载前所有查询安全放行");
            }
            this.aiEngineRef = engineRef;
            com.example.dns.proxy.dga.AiDgaFilterHandler handler =
                    new com.example.dns.proxy.dga.AiDgaFilterHandler(engineRef,
                            sqliteStorage.aiDgaLog(), true, filter.aiDgaThreshold());
            handler.updateMode(filter.aiDgaMode());

            startAiModelUpdater(engineRef, aiDir, filter.aiModelVersion());
            startAiAllowlistUpdater(aiDir, handler);
            startAiThreatReporter(handler, filter.aiReportEnabled());
            if (filter.aiDgaMode() == com.example.dns.config.AiDgaMode.BLOCK) {
                System.out.println("[WARN] AI 引擎运行于拦截模式：概率 > "
                        + filter.aiDgaThreshold()
                        + " 的查询直接返回 NXDOMAIN（云端白名单降噪豁免除外）");
            } else {
                System.out.println("AI 疑似 DGA 观察已启用（阈值 " + filter.aiDgaThreshold()
                        + "，仅落盘 / 绝不拦截）");
            }
            return handler;
        } catch (Throwable e) {
            System.err.println("[WARN] AI 疑似 DGA 检测挂载失败，不启用: " + e.getMessage());
            return null;
        }
    }

    /**
     * 加载本地缓存模型（{@code data/ai/dga_cnn_model.json}）。
     *
     * <p><b>v1.1.5-Beta2 起 jar 不再内置模型权重</b>（纯云端下发模式）：缓存缺失
     * 即抛异常，由 {@link #initAiDgaDetection} 降级为空引擎挂载，待
     * {@link com.example.dns.proxy.dga.AiModelUpdater} 云端命中后热装载。</p>
     *
     * @param aiDir 客户端模型缓存目录（{@code data/ai}）
     * @return 可用的不可变模型
     * @throws java.io.IOException 本地缓存缺失或损坏
     */
    private com.example.dns.proxy.dga.CnnModel loadLocalOrCachedModel(java.nio.file.Path aiDir)
            throws java.io.IOException {
        java.nio.file.Path cachedModel = aiDir.resolve("dga_cnn_model.json");
        java.nio.file.Path cachedMeta = aiDir.resolve("model_meta.txt");
        if (java.nio.file.Files.isRegularFile(cachedModel)) {
            com.example.dns.proxy.dga.CnnModel cached = com.example.dns.proxy.dga.CnnModelLoader.load(
                    cachedModel,
                    java.nio.file.Files.isRegularFile(cachedMeta) ? cachedMeta : null);
            System.out.println("[INFO] 使用本地缓存 AI 模型: " + cachedModel);
            return cached;
        }
        throw new java.io.IOException("本地无模型缓存（" + cachedModel
                + "），等待云端下发热装载");
    }

    /**
     * 启动 AI 模型热更新器（启动异步检查一次 + 每 24h；未绑定 API Key 时自动静默跳过）。
     *
     * @param modelVersion {@code filter.aiModelVersion}：auto 跟随最新，
     *                     或指定语义化版本（应用后持续对齐该版本）
     */
    private void startAiModelUpdater(
            java.util.concurrent.atomic.AtomicReference<com.example.dns.proxy.dga.CnnInferenceEngine> engineRef,
            java.nio.file.Path aiDir, String modelVersion) {
        if (aiModelUpdater != null) {
            return;
        }
        try {
            String baseUrl = System.getProperty("yiandns.aiModel.updateUrl",
                    com.example.dns.proxy.dga.AiModelUpdater.DEFAULT_BASE_URL);
            com.example.dns.proxy.dga.AiModelUpdater updater =
                    new com.example.dns.proxy.dga.AiModelUpdater(engineRef,
                            () -> licenseSettings == null ? "" : licenseSettings.current().apiKey(),
                            baseUrl, aiDir, sqliteStorage == null ? null : sqliteStorage.auditLog(),
                            metrics, 24);
            updater.setPinnedVersion(modelVersion);
            updater.start();
            this.aiModelUpdater = updater;
        } catch (RuntimeException e) {
            System.err.println("[WARN] AI 模型热更新启动失败: " + e.getMessage());
        }
    }

    /**
     * 启动 AI 拦截白名单拉取器（同域 baseUrl、每 24h ETag/304 协商；集合挂
     * 观察拦截器做降噪豁免；未绑定 Key 静默跳过）。
     */
    private void startAiAllowlistUpdater(java.nio.file.Path aiDir,
            com.example.dns.proxy.dga.AiDgaFilterHandler handler) {
        if (aiAllowlistUpdater != null) {
            handler.setAllowlist(aiAllowlistUpdater);
            return;
        }
        try {
            String baseUrl = System.getProperty("yiandns.aiModel.updateUrl",
                    com.example.dns.proxy.dga.AiModelUpdater.DEFAULT_BASE_URL);
            com.example.dns.proxy.dga.AiAllowlistUpdater updater =
                    new com.example.dns.proxy.dga.AiAllowlistUpdater(
                            () -> licenseSettings == null ? "" : licenseSettings.current().apiKey(),
                            baseUrl, aiDir,
                            sqliteStorage == null ? null : sqliteStorage.auditLog(),
                            metrics, 24);
            updater.start();
            this.aiAllowlistUpdater = updater;
            handler.setAllowlist(updater);
        } catch (RuntimeException e) {
            System.err.println("[WARN] AI 白名单拉取启动失败（不影响 DGA 观察）: "
                    + e.getMessage());
        }
    }

    /**
     * 启动/同步 AI 疑似威胁云端众包上报器（同域 baseUrl）。
     *
     * <p><b>三条件门槛</b>（缺一即不实例化虚拟线程并打明确 WARN）：
     * {@code filter.aiDgaEnabled=true}（调用方保证——上报挂载在 DGA 高危判定链上）、
     * {@code filter.aiReportEnabled=true}、license API Key 已绑定。
     * 开启后队列满丢弃、HTTP 5 秒短超时，绝不阻塞解析线程。</p>
     */
    private void startAiThreatReporter(
            com.example.dns.proxy.dga.AiDgaFilterHandler handler, boolean reportEnabled) {
        boolean keyBound = aiReportApiKeyBound();
        boolean active = reportEnabled && keyBound;
        if (reportEnabled && !keyBound) {
            warnAiReportGate("API Key 未绑定，无上报端点凭据"
                    + "（启用需 filter.aiDgaEnabled=true + filter.aiReportEnabled=true + API Key 三者齐备）；"
                    + "绑定 Key 后重新保存 AI Engine 配置或重启网关即可生效");
        }
        if (aiThreatReporter != null) {
            handler.setThreatReporter(aiThreatReporter);
            aiThreatReporter.updateEnabled(active);
            if (active) {
                aiReportGateReason = null;
            }
            return;
        }
        try {
            String baseUrl = System.getProperty("yiandns.aiModel.updateUrl",
                    com.example.dns.proxy.dga.AiModelUpdater.DEFAULT_BASE_URL);
            com.example.dns.proxy.dga.AiThreatReporter reporter =
                    new com.example.dns.proxy.dga.AiThreatReporter(
                            () -> licenseSettings == null ? "" : licenseSettings.current().apiKey(),
                            baseUrl, metrics, active);
            handler.setThreatReporter(reporter);
            if (active) {
                reporter.start();
                aiReportGateReason = null;
                System.out.println("[INFO] AI 疑似威胁云端上报已启用（5 分钟/100 条批量，"
                        + "仅 domain+probability）");
            }
            this.aiThreatReporter = reporter;
        } catch (RuntimeException e) {
            System.err.println("[WARN] AI 威胁上报器启动失败（不影响 DGA 观察）: "
                    + e.getMessage());
        }
    }

    /** license API Key 是否已绑定（license 子系统异常按未绑定处理，绝不影响网关）。 */
    private boolean aiReportApiKeyBound() {
        try {
            String key = licenseSettings == null ? null : licenseSettings.current().apiKey();
            return key != null && !key.isBlank();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * 上报门槛未满足的显式 WARN：相同原因不重复刷屏，原因变化（如改配置再保存）立即再告。
     *
     * @param reason 缺失条件描述
     */
    private void warnAiReportGate(String reason) {
        if (reason.equals(aiReportGateReason)) {
            return;
        }
        aiReportGateReason = reason;
        System.err.println("[WARN] AI 疑似威胁上报不启用: " + reason);
    }

    /**
     * filter 段热更新：同步 AI 疑似 DGA 检测的启用开关与阈值（含运行期首次开启时惰性挂载）。
     *
     * @param config 新配置
     */
    private synchronized void applyAiDga(DnsConfig config) {
        DnsConfig.FilterConfig filter = config.filter();
        // 特征库版本偏好热更新：auto/指定版本即刻同步到更新器并异步触发对齐
        if (aiModelUpdater != null) {
            aiModelUpdater.setPinnedVersion(filter.aiModelVersion());
            aiModelUpdater.triggerCheck();
        }
        com.example.dns.proxy.dga.AiDgaFilterHandler handler = aiDgaFilterHandler;
        if (!filter.aiDgaEnabled()) {
            if (handler != null) {
                handler.updateEnabled(false);
            }
            if (aiThreatReporter != null) {
                aiThreatReporter.updateEnabled(false);
            }
            if (filter.aiReportEnabled()) {
                warnAiReportGate("filter.aiReportEnabled=true 依赖 filter.aiDgaEnabled=true"
                        + "（上报样本来自 DGA 高危判定链），当前 aiDgaEnabled=false");
            }
            return;
        }
        if (handler != null) {
            handler.updateEnabled(true);
            handler.updateThreshold(filter.aiDgaThreshold());
            // 运行模式免重启热切换（保存即生效）：BLOCK↔OBSERVE 均打印切换轨迹
            com.example.dns.config.AiDgaMode previousMode = handler.mode();
            handler.updateMode(filter.aiDgaMode());
            if (previousMode != handler.mode()) {
                System.out.println(handler.mode()
                        == com.example.dns.config.AiDgaMode.BLOCK
                        ? "[WARN] AI 引擎已切换至拦截模式（高危 NXDOMAIN，白名单降噪豁免除外）"
                        : "[INFO] AI 引擎已切换至观察模式（仅告警，绝不拦截）");
            }
            // 上报启用统一走三条件门槛（aiDgaEnabled 本分支已满足，内部再校验
            // aiReportEnabled + API Key；缺项 WARN 去重，条件补齐后热生效零重启）
            startAiThreatReporter(handler, filter.aiReportEnabled());
            if (aiModelUpdater != null) {
                // 配置里改了特征库版本偏好（auto/指定）：即刻同步并异步对齐
                aiModelUpdater.setPinnedVersion(filter.aiModelVersion());
                aiModelUpdater.triggerCheck();
            }
            return;
        }
        com.example.dns.proxy.dga.AiDgaFilterHandler created = initAiDgaDetection(config);
        if (created != null) {
            aiDgaFilterHandler = created;
            if (pipeline != null) {
                pipeline.setAiDgaHandler(created);
            }
        }
    }

    /**
     * MLP 流量趋势预测引擎装配（start 第 2.6 步）：
     * <ul>
     *   <li>{@code TimeSeriesCollector}：168h 环形缓冲 + 600s QPS 差分环，
     *       以 {@code dns.query.total} 累计值每秒差分——查询热路径零新增调用；</li>
     *   <li>{@code MlpInferenceEngine}：加载 {@code /model/qps_mlp.json}（7→16 ReLU→1 线性），
     *       权重经 {@code AtomicReference} 原子热替换，推理零分配零锁；</li>
     *   <li>{@code TrafficPredictionService}：整点推理 + warning/confidence 快照发布
     *       （{@code GET /api/v1/metrics/predict} 数据源）+ {@code metrics_prediction} 落库；</li>
     *   <li>{@code MlpRetrainingScheduler}：低谷窗口（5 分钟 QPS &lt; 10% 容量且持续 5 分钟）
     *       才允许在线重训练；&gt; 30% 容量高峰强制跳过。</li>
     * </ul>
     * SQLite 不可用时降级纯内存（不落库、不在线学习）；任何失败 WARN 后不挂载组件，
     * 预测 API 返回 503，绝不阻断启动。
     */
    private void initTrafficPrediction() {
        com.example.dns.proxy.predict.TimeSeriesCollector collector = null;
        try {
            collector = new com.example.dns.proxy.predict.TimeSeriesCollector(
                    () -> metrics.getCounterValue("dns.query.total"),
                    System::currentTimeMillis,
                    0L);
            com.example.dns.proxy.predict.SqlitePredictionAdapter adapter = null;
            com.example.dns.proxy.predict.PredictionStore store =
                    com.example.dns.proxy.predict.PredictionStore.NOOP;
            com.example.dns.proxy.predict.MlpRetrainingScheduler.TrainingDataLoader dataLoader = null;
            if (sqliteStorage != null) {
                adapter = new com.example.dns.proxy.predict.SqlitePredictionAdapter(
                        sqliteStorage.storage(),
                        new com.example.dns.storage.MetricsPredictDao());
                store = adapter;
                dataLoader = adapter;
            } else {
                System.err.println("[WARN] SQLite 持久化不可用：MLP 预测为纯内存模式"
                        + "（重启丢历史，低谷在线学习关闭）");
            }
            collector.setPredictionStore(store);
            seedTrafficRing(collector, adapter);

            com.example.dns.proxy.predict.MlpModel model =
                    com.example.dns.proxy.predict.MlpModelLoader.loadDefault();
            // labelMax 自适应校准：72h 冷启动整点刷新 → 冻结 → 每 168h 滚动校正（Mean×3），
            // AtomicReference 一步热替换 + prediction_meta 落盘；无 SQLite 时纯内存状态机照常运转
            calibrationEngine = new com.example.dns.proxy.predict.CalibrationEngine(
                    model.labelMax(), adapter, System::currentTimeMillis);
            com.example.dns.proxy.predict.MlpInferenceEngine engine =
                    new com.example.dns.proxy.predict.MlpInferenceEngine(
                            model, calibrationEngine::currentLabelMax);
            trafficPredictionService = new com.example.dns.proxy.predict
                    .TrafficPredictionService(collector, engine, store);
            mlpRetrainingScheduler = new com.example.dns.proxy.predict
                    .MlpRetrainingScheduler(collector, engine, dataLoader);
            collector.start();
            calibrationEngine.start();   // start 内先同步 restoreFromStore，再进入小时级刷新循环
            trafficPredictionService.start();
            mlpRetrainingScheduler.start();
            timeSeriesCollector = collector;
            System.out.println("[INFO] MLP 流量趋势预测引擎已装配：7→16(ReLU)→1 模型 "
                    + com.example.dns.proxy.predict.MlpModelLoader.DEFAULT_RESOURCE
                    + "，容量基准 " + (int) com.example.dns.proxy.predict
                    .MlpRetrainingScheduler.CAPACITY_QPS + " QPS（低谷<10%、高峰>30%强制跳过）");
        } catch (java.io.IOException | RuntimeException e) {
            System.err.println("[WARN] MLP 预测引擎装配失败，未挂载（预测 API 返回 503，解析链路无影响）: "
                    + e.getMessage());
            if (trafficPredictionService != null) {
                trafficPredictionService.close();
                trafficPredictionService = null;
            }
            if (collector != null) {
                collector.close();
            }
        }
    }

    /** 重启回灌：把库中最近 168 个已封口小时 seed 进环形缓冲（读失败自然为 null 跳过）。 */
    private void seedTrafficRing(com.example.dns.proxy.predict.TimeSeriesCollector collector,
                                 com.example.dns.proxy.predict.SqlitePredictionAdapter adapter) {
        if (adapter == null) {
            return;
        }
        long nowMs = System.currentTimeMillis();
        long sinceHour = nowMs / com.example.dns.proxy.predict.TimeSeriesCollector.HOUR_MILLIS
                - com.example.dns.proxy.predict.TimeSeriesCollector.RING_CAPACITY;
        collector.seedFromDb(adapter.loadHourTrafficSince(sinceHour), nowMs);
    }

    /** 逆序停Prediction引擎（幂等）：学习调度 → labelMax 校准 → 预测服务 → 小时采集，须先于 SQLite 断连。 */
    private void closeTrafficPrediction() {
        if (mlpRetrainingScheduler != null) {
            try {
                mlpRetrainingScheduler.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 停止 MLP 重训练调度失败: " + e.getMessage());
            }
            mlpRetrainingScheduler = null;
        }
        if (calibrationEngine != null) {
            try {
                calibrationEngine.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 停止 labelMax 校准引擎失败: " + e.getMessage());
            }
            calibrationEngine = null;
        }
        if (trafficPredictionService != null) {
            try {
                trafficPredictionService.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 停止流量预测服务失败: " + e.getMessage());
            }
            trafficPredictionService = null;
        }
        if (timeSeriesCollector != null) {
            try {
                timeSeriesCollector.close();
            } catch (RuntimeException e) {
                System.err.println("[WARN] 停止小时流量采集器失败: " + e.getMessage());
            }
            timeSeriesCollector = null;
        }
    }

    /**
     * 统计快照采集（后台刷盘线程每 5 秒调用；只读内存计数器，热路径零参与）。
     * 键约定见 {@code SqlitePersistenceService.KEY_*}。
     */
    private Map<String, Double> collectStatsSnapshot() {
        Map<String, Double> values = new LinkedHashMap<>();
        if (metrics instanceof InMemoryMetricsRegistry registry) {
            registry.counterSnapshot().forEach((name, count) ->
                    values.put(com.example.dns.storage.SqlitePersistenceService.KEY_COUNTER_PREFIX
                            + name, (double) count));
        }
        if (performanceMetrics != null) {
            // 0 值不落库：管理端「清除统计数据」后 statistics 表保持真正为空
            //（否则下一轮快照会把 0 值行写回，看似"清除不彻底"）；有实际累计量时照常持久化
            long failures = performanceMetrics.lifetimeFailuresValue();
            if (failures > 0) {
                values.put(com.example.dns.storage.SqlitePersistenceService.KEY_LIFETIME_FAILURES,
                        (double) failures);
            }
            long peakCount = performanceMetrics.lifetimePeakCountRaw();
            if (peakCount > 0) {
                values.put(com.example.dns.storage.SqlitePersistenceService.KEY_LIFETIME_PEAK_COUNT,
                        (double) peakCount);
            }
        }
        return values;
    }

    /**
     * 重启恢复：把 SQLite statistics 表的累计值 seed 回内存（必须在流水线启动前执行，
     * 与热路径无竞态；峰值按 max 恢复不会回退）。
     */
    private void applyStatsSnapshot(Map<String, Double> persisted) {
        long failures = 0L;
        long peakCount = 0L;
        for (Map.Entry<String, Double> entry : persisted.entrySet()) {
            String key = entry.getKey();
            long value = Math.round(entry.getValue());
            if (key.startsWith(com.example.dns.storage.SqlitePersistenceService.KEY_COUNTER_PREFIX)) {
                if (metrics instanceof InMemoryMetricsRegistry registry) {
                    registry.seedCounter(
                            key.substring(com.example.dns.storage
                                    .SqlitePersistenceService.KEY_COUNTER_PREFIX.length()), value);
                }
            } else if (com.example.dns.storage.SqlitePersistenceService.KEY_LIFETIME_FAILURES.equals(key)) {
                failures = value;
            } else if (com.example.dns.storage.SqlitePersistenceService.KEY_LIFETIME_PEAK_COUNT.equals(key)) {
                peakCount = value;
            }
        }
        if (performanceMetrics != null && (failures > 0 || peakCount > 0)) {
            performanceMetrics.seedLifetime(failures, peakCount);
        }
    }

    private List<DnsPlugin> loadPlugins(DnsConfig config) {
        List<DnsPlugin> loaded;
        try {
            loaded = PluginLoader.loadAll();
        } catch (IOException e) {
            System.err.println("[WARN] 插件目录加载失败，跳过插件: " + e.getMessage());
            return List.of();
        }
        Map<String, String> pluginConfig = flattenPluginConfig(config.plugins());
        List<DnsPlugin> started = new ArrayList<>();
        for (DnsPlugin plugin : loaded) {
            try {
                plugin.start(new SimplePluginContext(pluginConfig));
                started.add(plugin);
            } catch (RuntimeException e) {
                System.err.println("[WARN] 插件启动失败已跳过: " + plugin.getName()
                        + " - " + e.getMessage());
            }
        }
        return List.copyOf(started);
    }

    // ===== 运行期热更新（Web 管理端 PUT /api/config 触发） =====

    /** 上游变更：按最新服务器列表与查询方式重建 UpstreamForwarder 并注入流水线，关闭旧转发器。 */
    private synchronized void applyUpstreams(DnsConfig config) {
        if (config == lastUpstreamConfig) {
            // 同一次保存可能同时变更 upstreams 与 upstream 两段，监听器会各回调一次；
            // 配置对象未变时跳过，避免无谓地二次重建转发器（旧装配会被立即关闭，
            // 窗口内的在途查询可能因此拿到已释放的 resolver 而失败）。
            return;
        }
        UpstreamForwarder previous = forwarder;
        WeightedUpstreamScheduling previousScheduling = weightedScheduling;
        ForwarderBundle rebuilt;
        try {
            rebuilt = buildForwarder(config.upstreams(), config.upstream().strategy(), metrics);
        } catch (RuntimeException e) {
            System.err.println("[WARN] 上游配置热更新失败，保持原上游: " + e.getMessage());
            return;
        }
        try {
            if (pipeline != null) {
                pipeline.updateResolver(rebuilt.forwarder());
                pipeline.setDomainMatcherSupplier(rebuilt.forwarder()::domainMatcher);
            }
        } catch (RuntimeException e) {
            // 注入失败：释放新装配，旧转发器继续服务
            try {
                rebuilt.forwarder().close();
            } catch (RuntimeException ignored) {
            }
            if (rebuilt.scheduling() != null) {
                rebuilt.scheduling().close();
            }
            System.err.println("[WARN] 上游配置热更新失败（流水线注入异常），保持原上游: "
                    + e.getMessage());
            return;
        }
        forwarder = rebuilt.forwarder();
        weightedScheduling = rebuilt.scheduling();
        lastUpstreamConfig = config;
        // 节点增删/重排（身份签名变化）或显式开启开关时清零复用的熔断与积分状态：
        // 否则“删除后重新添加”的节点会直接沿用旧的熔断 open 状态，用户无法排查。
        boolean resetState = config.upstream().resetStateOnUpdate()
                || (!lastUpstreamIdentities.isEmpty()
                && !rebuilt.identities().equals(lastUpstreamIdentities));
        if (resetState) {
            upstreamStateRegistry.reset();
        }
        lastUpstreamIdentities = rebuilt.identities();
        if (previous != null) {
            try {
                previous.close();
            } catch (RuntimeException ignored) {
            }
        }
        if (previousScheduling != null) {
            previousScheduling.close();
        }
        // 旧采样线程已停止后再启动新线程，避免两个调度器并发写同一批 NodeMetrics。
        if (weightedScheduling != null) {
            weightedScheduling.start();
        }
        upstreamStateRegistry.retain(rebuilt.upstreamConfig().endpoints(),
                rebuilt.upstreamConfig().failureThreshold(),
                rebuilt.upstreamConfig().cooldownMs());
        // 新转发器的分流匹配树是空的：转发器整体重建后必须重新应用分流规则，
        // 否则一次上游保存会把域名分流静默清空。
        applyDomainRouting(config);
        System.out.println("[HOT] 上游配置已热更新，共 " + config.upstreams().size()
                + " 个上游，查询方式: " + config.upstream().strategy()
                + (resetState ? "，已重置熔断/RTT 状态" : ""));
    }

    /**
     * 域名分流（Split DNS）装配：解析配置中的 domainRouting 条目为分流规则，
     * 交给转发器在后台构建倒序匹配树并原子切换（无效条目告警跳过，不阻断其余规则）。
     * 校验层（ConfigValidator.validateDomainRouting）已在保存前拦截环路配置；
     * 此处对漏网条目仅做防御性跳过。
     */
    private void applyDomainRouting(DnsConfig config) {
        if (forwarder == null) {
            return;
        }
        List<DomainRoutingRule> rules = new ArrayList<>();
        for (DnsConfig.DomainRoutingEntry entry : config.domainRouting()) {
            try {
                rules.add(DomainRoutingRule.of(entry.domainPattern(),
                        entry.upstreamAddress(), entry.timeoutMs()));
            } catch (RuntimeException e) {
                System.err.println("[WARN] 域名分流规则无效已跳过: " + entry.domainPattern()
                        + " -> " + entry.upstreamAddress() + " - " + e.getMessage());
            }
        }
        forwarder.setDomainRouting(rules);
    }

    /**
     * 管理端一键重置：清零全部活跃节点的熔断计数与 RTT 积分，并立即按清零后的指标
     * 重算一次权重（趋势预测生效，其他策略仅清熔断）。
     *
     * @return 供界面展示的结果描述
     */
    public synchronized String resetUpstreamState() {
        upstreamStateRegistry.reset();
        if (forwarder != null) {
            // 分流专属上游的熔断器独立于默认池，一并清零保证“重置状态”语义完整
            forwarder.resetRoutingHealth();
        }
        if (weightedScheduling != null) {
            weightedScheduling.refreshWeights();
        }
        int nodes = Math.max(upstreamStateRegistry.trackedHealthCount(),
                upstreamStateRegistry.trackedMetricsCount());
        return "已重置 " + nodes + " 个上游节点的熔断与 RTT 状态";
    }

    /** 缓存变更：重建缓存引擎并注入流水线（enabled=false 时置空）。 */
    private synchronized void applyCache(DnsConfig config) {
        DnsCache rebuilt = initCache(config.cache());
        cache = rebuilt;
        if (pipeline != null) {
            pipeline.updateCache(rebuilt);
        }
        System.out.println("[HOT] 缓存配置已热更新: " + (rebuilt == null
                ? "已关闭" : "启用[" + cacheEngineLabel() + "](" + config.cache().maxEntries() + " 条)"));
    }

    /**
     * P0-6 递归 ACL 热更新：合规关闭时关闭 ACL（允许所有源 IP）；合规开启时按
     * {@code server.allowRecursion} 构建 CIDR 匹配器，空列表表示全部拒绝。
     * 该方法只在启动/配置变更时调用，不进入逐查询路径。
     */
    private void applyRecursionAcl(DnsConfig config) {
        if (pipeline == null) {
            return;
        }
        boolean level2 = config.compliance().level2Enabled();
        List<String> allowRecursion = config.server().allowRecursion();
        ClientMatcher matcher = null;
        if (level2 && allowRecursion != null && !allowRecursion.isEmpty()) {
            try {
                matcher = ClientMatcher.of(String.join(",", allowRecursion));
            } catch (IllegalArgumentException e) {
                // ConfigValidator 已拒绝非法 CIDR；此处防御性降级为全部拒绝
                System.err.println("[WARN] 递归 ACL 配置无效，按全部拒绝处理: " + e.getMessage());
            }
        }
        pipeline.setRecursionAcl(level2, matcher);
        if (level2) {
            System.out.println("[INFO] 递归 ACL 已启用，允许网段："
                    + (matcher == null ? "无（全部拒绝）" : String.join(", ", allowRecursion)));
        }
    }

    /** 协议变更：热启停 UDP/TCP/DoT/DoH/DoQ 监听；失败时回滚到上一套已应用配置。 */
    private synchronized void applyServer(DnsConfig config) {
        DnsConfig fallback = appliedConfig;

        try {
            rebuildTransportServers(config);
            appliedConfig = config;
            // 全局递归开关随 server 段热更新：RA 出口校准立即采用新值
            if (pipeline != null) {
                pipeline.setRecursionEnabled(config.server().recursionEnabled());
                applyRecursionAcl(config);
            }
            System.out.println("[HOT] DNS 协议配置已热更新（递归解析: "
                    + (config.server().recursionEnabled() ? "开启" : "关闭") + "）");
        } catch (RuntimeException e) {
            System.err.println("[WARN] DNS 协议热更新失败: " + e.getMessage());
            if (fallback != null) {
                try {
                    rebuildTransportServers(fallback);
                    // 回滚传输监听的同时回滚递归开关/ACL，保证配置整体一致
                    if (pipeline != null) {
                        pipeline.setRecursionEnabled(fallback.server().recursionEnabled());
                        applyRecursionAcl(fallback);
                    }
                    System.out.println("[HOT] 已回滚到上一套协议监听配置");
                } catch (RuntimeException rollbackError) {
                    System.err.println("[ERROR] 协议监听回滚失败: " + rollbackError.getMessage());
                }
            }
        }
    }

    /** 停旧监听后按新配置重建；任一失败抛 RuntimeException 由 applyServer 回滚。 */
    private void rebuildTransportServers(DnsConfig config) {
        DnsConfig.ServerConfig server = config.server();
        stopTransportServers();
        if (server.udpEnabled()) {
            try {
                udpServer = startUdpWithRetry(server);
            } catch (IOException e) {
                throw new PortInUseException("UDP", server.udpPort(), e);
            }
            System.out.println("  DNS UDP  : " + ListenBinding.describe(udpServer.localAddress()));
        }
        if (server.tcpPort() > 0) {
            try {
                tcpServer = startTcpWithRetry(server);
            } catch (IOException e) {
                throw new PortInUseException("TCP", server.tcpPort(), e);
            }
            System.out.println("  DNS TCP  : " + ListenBinding.describe(tcpServer.localAddress()));
        }
        initSecureTransports(config, handler);
    }

    /** P1-15：按源 IP 限速器单例（synchronized 懒初始化，跨热重建共享桶状态）。 */
    private synchronized com.example.dns.proxy.concurrent.PerIpRateLimiter udpRateLimiter() {
        if (udpRateLimiter == null) {
            udpRateLimiter = new com.example.dns.proxy.concurrent.PerIpRateLimiter(metrics,
                    () -> configManager.current().compliance().level2Enabled());
        }
        return udpRateLimiter;
    }

    /** 热重启时旧 socket 释放可能有毫秒级延迟，绑定失败短暂重试。 */
    private UdpDnsProxyServer startUdpWithRetry(DnsConfig.ServerConfig server) throws IOException {
        IOException last = null;
        for (int i = 0; i < 10; i++) {
            UdpDnsProxyServer udp = new UdpDnsProxyServer(
                    serverListenAddress(server, server.udpPort()), handler,
                    queryGuard);
            // P1-15：热重建复用同一限速器单例（桶状态跨重建保留）
            udp.setRateLimiter(udpRateLimiter());
            try {
                udp.start();
                return udp;
            } catch (IOException e) {
                last = e;
                sleepQuietly(100L);
            }
        }
        throw last == null ? new IOException("UDP 绑定失败") : last;
    }

    private TcpDnsProxyServer startTcpWithRetry(DnsConfig.ServerConfig server) throws IOException {
        IOException last = null;
        for (int i = 0; i < 10; i++) {
            TcpDnsProxyServer tcp = new TcpDnsProxyServer(
                    serverListenAddress(server, server.tcpPort()), handler, connections,
                    server.maxRequestTime(), connectionGuard);
            try {
                tcp.start();
                return tcp;
            } catch (IOException e) {
                last = e;
                sleepQuietly(100L);
            }
        }
        throw last == null ? new IOException("TCP 绑定失败") : last;
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * DNS 数据面统一监听地址换算：ipv6Enabled 语义由 {@link DnsConfig.ServerConfig#listenBindAddress()}
     * 解析（IPv4 通配 → {@code ::}），六个协议入口共用，杜绝各监听器各算各的。
     */
    private static InetSocketAddress serverListenAddress(DnsConfig.ServerConfig server, int port) {
        return new InetSocketAddress(server.listenBindAddress(), port);
    }

    /** ipv6Enabled=true 但 bindAddress 显式指定非通配 IPv4/主机名时开关被忽略，启动给出一次 WARN。 */
    private static void warnIpv6BindMismatch(DnsConfig.ServerConfig server) {
        if (server.ipv6Enabled() && !server.isIpv6ListenEffective()) {
            System.err.println("[WARN] server.ipv6Enabled=true 但 bindAddress 显式指定了 "
                    + server.bindAddress() + "（非 IPv4 通配），IPv6 监听不会生效；"
                    + "如需 IPv6 请将 bindAddress 设为 0.0.0.0（双栈）或显式 IPv6 地址");
        }
    }

    /**
     * Web 管理面监听地址：ipv6Enabled=true 且 web.bindAddress 为 IPv4 通配 0.0.0.0 时跟随改绑 {@code ::}；
     * 具体 IPv4（默认 127.0.0.1 形态）与显式 IPv6 保持原语义——JDK HttpServer 无 socket option 通道，
     * 绑定 {@code ::} 后 IPv4 可达性取决于操作系统 IPV6_V6ONLY 默认值，故给出一次性提示。
     * <p>
     * 公网绑定策略（2026-12-06 用户拍板）：允许管理面绑定公网（含 0.0.0.0/::/公网 IP），
     * 不做启动阻断——防暴露改由防抓取双保险（robots.txt + X-Robots-Tag 等三安全头）与
     * 登录频控（5 次/60s）承担；原「严禁公网绑定 FATAL 阻断」已按用户要求撤销。
     */
    private static String webListenBind(DnsConfig config) {
        DnsConfig.WebConfig web = config.web();
        String bind = web.bindAddress();
        if (config.server().ipv6Enabled() && "0.0.0.0".equals(bind)) {
            System.out.println("[INFO] Web 管理面随 server.ipv6Enabled 改绑 [::]；"
                    + "JDK HttpServer 无法设置 IPV6_V6ONLY，IPv4 可达性随操作系统默认——"
                    + "需保留 127.0.0.1 本机管理访问时请将 web.bindAddress 保持为具体 IPv4 地址");
            return "::";
        }
        return bind;
    }

    private void stopTransportServers() {
        if (doqServer != null) {
            try {
                doqServer.stop();
            } catch (RuntimeException ignored) {
            }
            doqServer = null;
        }
        if (dohServer != null) {
            try {
                dohServer.stop();
            } catch (RuntimeException ignored) {
            }
            dohServer = null;
        }
        if (dotServer != null) {
            try {
                dotServer.stop();
            } catch (RuntimeException ignored) {
            }
            dotServer = null;
        }
        if (tcpServer != null) {
            try {
                tcpServer.stop();
            } catch (RuntimeException ignored) {
            }
            tcpServer = null;
        }
        if (udpServer != null) {
            try {
                udpServer.stop();
            } catch (RuntimeException ignored) {
            }
            udpServer = null;
        }
    }

    private DnsCache initCache(DnsConfig.CacheConfig cacheConfig) {
        if (!cacheConfig.enabled()) {
            return null;
        }
        if (isFrequencyEngineSelected()) {
            return CachingDnsCacheProvider.frequency(cacheConfig.maxEntries(),
                    cacheConfig.defaultTtlSeconds(), cacheConfig.negativeTtlSeconds(),
                    cacheConfig.minTtlSeconds(), cacheConfig.maxTtlSeconds()).engine();
        }
        return CachingDnsCacheProvider.caffeine(cacheConfig.maxEntries(),
                cacheConfig.defaultTtlSeconds(), cacheConfig.negativeTtlSeconds(),
                cacheConfig.minTtlSeconds(), cacheConfig.maxTtlSeconds()).engine();
    }

    /** 缓存引擎选择：默认「频率感知」；显式设置 -Ddns.cache.engine=caffeine 可回退标准引擎。 */
    private static boolean isFrequencyEngineSelected() {
        return isFrequencyEngineSelected(System.getProperty("dns.cache.engine"));
    }

    /**
     * 纯函数便于单测：未配置或 frequency → 频率感知（默认）；
     * caffeine → 标准 Caffeine 引擎（回滚开关）；其他值告警后仍按默认处理。
     */
    static boolean isFrequencyEngineSelected(String engine) {
        String value = engine == null ? "" : engine.trim();
        if (value.isEmpty() || "frequency".equalsIgnoreCase(value)) {
            return true;
        }
        if ("caffeine".equalsIgnoreCase(value)) {
            return false;
        }
        System.err.println("[WARN] 未知缓存引擎: " + value + "，已按默认 frequency 处理");
        return true;
    }

    /** 启动横幅/热更新日志展示用的引擎名。 */
    private static String cacheEngineLabel() {
        return isFrequencyEngineSelected() ? "频率感知" : "标准";
    }

    private ForwarderBundle buildForwarder(List<DnsConfig.UpstreamEntry> upstreams,
                                             String strategyRaw,
                                             MetricsRegistry metrics) {
        List<UpstreamEndpoint> endpoints = new ArrayList<>();
        for (DnsConfig.UpstreamEntry entry : upstreams) {
            try {
                endpoints.add(toEndpoint(entry));
            } catch (RuntimeException e) {
                System.err.println("[WARN] 上游条目无效已跳过: " + entry.address()
                        + " - " + e.getMessage());
            }
        }
        if (endpoints.isEmpty()) {
            throw new GatewayStartupException("无可用上游服务器（upstreams 全部无效）");
        }
        LoadBalanceStrategy strategy = LoadBalanceStrategy.fromConfig(strategyRaw);

        UpstreamConfig upstreamConfig = UpstreamConfig.builder()
                .endpoints(endpoints)
                .strategy(strategy)
                .build();
        List<UpstreamCandidate> candidates =
                UpstreamForwarder.createCandidates(upstreamConfig, upstreamStateRegistry);
        // 只有「趋势预测」启用动态权重调度器；负载均衡/并行请求保持原有选择器与零额外后台开销。
        WeightedUpstreamScheduling scheduling = strategy == LoadBalanceStrategy.TREND_PREDICTION
                ? WeightedUpstreamScheduling.create(candidates, upstreamStateRegistry)
                : null;
        try {
            UpstreamSelector selector;
            if (strategy == LoadBalanceStrategy.TREND_PREDICTION) {
                // 趋势预测：SWRR 首选 + 发布权重降序 failover（无锁）
                selector = scheduling.selector();
            } else if (strategy == LoadBalanceStrategy.PARALLEL) {
                // 并行请求不使用候选顺序，保留原顺序选择器
                selector = new SequentialSelector(candidates);
            } else {
                // 负载均衡及旧策略：selector=null，由 UpstreamForwarder 按 strategy 创建原有选择器，
                // 行为与接入动态调度前完全一致。
                selector = null;
            }
            UpstreamForwarder.RttRecorder rttRecorder =
                    scheduling == null ? null : scheduling::recordRtt;
            UpstreamForwarder built = new UpstreamForwarder(
                    upstreamConfig, candidates, selector, metrics, rttRecorder);
            return new ForwarderBundle(built, scheduling, upstreamConfig,
                    UpstreamStateRegistry.identitiesOf(endpoints));
        } catch (RuntimeException e) {
            if (scheduling != null) {
                scheduling.close();
            }
            throw e;
        }
    }

    /**
     * 一次上游装配的产物：转发器 + 与之共享候选/熔断实例的动态调度器 +
     * 本次实际生效的上游配置与节点身份序列（供状态裁剪与签名比对）。
     */
    private record ForwarderBundle(UpstreamForwarder forwarder,
                                   WeightedUpstreamScheduling scheduling,
                                   UpstreamConfig upstreamConfig,
                                   List<String> identities) {
    }

    /**
     * 安全传输装配：三协议任一启用即加载一次 PEM 证书（TLS/ 目录，配对校验失败抛启动级异常），
     * 配置了 server.hostname 时校验叶证书覆盖该对外域名（SAN 优先，CN 回退），
     * DoT/DoH/DoQ 依次启动并共享同一份证书材料；端口占用沿用 PortInUseException 语义，
     * 任一启动失败由 start() 捕获后统一 close() 逆序回滚。
     */
    private void initSecureTransports(DnsConfig config, DnsServerHandler handler) {
        DnsConfig.ServerConfig server = config.server();
        DnsConfig.DotConfig dot = server.dot();
        DnsConfig.DohConfig doh = server.doh();
        DnsConfig.DoqConfig doq = server.doq();
        boolean anySecureEnabled = dot.enabled() || doh.enabled() || doq.enabled();

        if (!anySecureEnabled) {
            if (!server.hostname().isBlank()) {
                System.err.println("[WARN] 已配置 server.hostname=" + server.hostname()
                        + " 但未启用任何安全传输（DoT/DoH/DoQ），域名暂不生效");
            }
            return;
        }
        tlsMaterial = TlsMaterialLoader.load(server.tls().certFile(), server.tls().keyFile());
        if (!server.hostname().isBlank() && !tlsMaterial.coversHostname(server.hostname())) {
            throw new GatewayStartupException("TLS 证书未覆盖对外服务域名 server.hostname="
                    + server.hostname() + "，证书实际覆盖: " + tlsMaterial.coveredDnsNames()
                    + "。请更换包含该域名的证书（如 Let's Encrypt）或修正 server.hostname");
        }
        String minTlsVersion = server.tls().minVersion();
        if (dot.enabled()) {
            dotServer = new DoTServer(
                    serverListenAddress(server, dot.port()),
                    handler, tlsMaterial, connections, minTlsVersion,
                    queryGuard, server.maxRequestTime(), connectionGuard);
            dotServer.start();
        }
        if (doh.enabled()) {
            dohServer = new DoHServer(
                    serverListenAddress(server, doh.port()),
                    handler, tlsMaterial, doh.path(), connections, minTlsVersion,
                    queryGuard, server.maxRequestTime(), connectionGuard);
            dohServer.start();
        }
        if (doq.enabled()) {
            doqServer = new DoQServer(
                    serverListenAddress(server, doq.port()), handler, tlsMaterial,
                    queryGuard);
            doqServer.start();
        }
    }

/**
     * YiAN-Link 私有传输装配：把解密后的 DNS 报文连同真实 TCP 客户端地址交给既有 DnsServerHandler，
     * 传输层本身不参与解析/缓存/过滤；配置未启用时不监听。
     */
    private void initYiANLink(DnsConfig config, DnsServerHandler handler) {
        YiANLinkConfig link = config.yianlink();
        if (!link.enabled()) {
            return;
        }
        byte[] psk = YiANLinkCrypto.presharedKey(link.psk());
        YiANLinkServer server = new YiANLinkServer(
                serverListenAddress(config.server(), link.port()),
                psk,
                (payload, clientIp) -> handler.process(payload, clientIp, "YIANLINK"),
                connections);
        try {
            server.start();
        } catch (IOException e) {
            throw new PortInUseException("YiAN-Link", link.port(), e);
        }
        yianLinkServer = server;
    }


    private void initWebAdmin(DnsConfig config) {
        DnsConfig.WebConfig webConfig = config.web();
        if (!webConfig.enabled()) {
            return;
        }
        webAdmin = WebAdminServer.builder(
                        new InetSocketAddress(webListenBind(config), webConfig.port()))
                .configManager(configManager)
                .metrics(metrics)
                .performanceMetrics(performanceMetrics)
                .queryLog(queryLog)
                .plugins(plugins)
                .ruleService(ruleService)
                .zoneManager(zoneManager)
                .license(new WebAdminServer.LicenseComponents(
                        licenseSettings, licenseClient, apiRuleSources, telemetryReporter,
                        apiAutoUpdater))
                .cache(cache)
                .connectionTracker(connections)
                .restartHandler(this::requestRestart)
                .shutdownHandler(this::requestShutdown)
                .upstreamStateResetter(this::resetUpstreamState)
                .sqlitePersistence(sqliteStorage)
                // 默认管理员首次登录强制改密（生产装配开启；测试/旧装配默认关闭以保持行为不变）
                .enforceInitialPasswordChange(true)
                .predictionSource(trafficPredictionService)

                // AI Engine：状态/版本列表由 lambda 闭包捕获更新器（web-admin 不依赖
                // dga 类型）；更新器未装配（AI 关/FREE）时快照 available:false
                .aiEngine(new WebAdminServer.AiEngineFacade(
                        this::aiEngineStatus,
                        () -> aiModelUpdater == null ? "{\"versions\":[]}"
                                : aiModelUpdater.fetchVersionsJson(),
                        () -> {
                            if (aiModelUpdater != null) {
                                aiModelUpdater.triggerCheck();
                            }
                            if (aiAllowlistUpdater != null) {
                                Thread.ofVirtual().name("ai-allowlist-trigger")
                                        .start(aiAllowlistUpdater::check);
                            }
                        }))
                .build();
        try {
            webAdmin.start();
        } catch (WebAdminServer.ComplianceComponentsMissingException e) {
            // P1-H1（fail-closed）：合规开启且关键组件缺失 → 管理面拒绝启动
            //（[FATAL] 组件清单与修复方向已由 WebAdminServer 打印）；DNS 查询服务
            // 与其余组件照常运行，webAdmin 置 null（close/printBanner 判空已兼容）
            System.err.println("[FATAL] 管理面已拒绝启动（fail-closed）："
                    + "compliance.level2Enabled=true 时必须保证 SQLite/审计/多用户体系可用。");
            System.err.println("[FATAL] DNS 查询服务继续运行；修复上述组件后重启以恢复管理面。");
            webAdmin = null;
        } catch (IOException e) {
            throw new PortInUseException("Web", webConfig.port(), e);
        }
    }

    static UpstreamEndpoint toEndpoint(DnsConfig.UpstreamEntry entry) {
        UpstreamProtocol protocol = UpstreamProtocol.valueOf(
                entry.protocol().trim().toUpperCase(Locale.ROOT));
        // 地址允许 URL 形式：DoH 用 https://doh.pub/dns-query、DoT 用 tls://dot.pub；
        // 协议以配置项为准，scheme 仅用于推导默认端口与 DoH 路径（不再把整段 URL 当主机名）
        UpstreamAddressParser.Parsed parsed = UpstreamAddressParser.parse(entry.address(), protocol);
        String tlsServerName = protocol == UpstreamProtocol.DOT ? parsed.host() : null;
        // 节点权重统一由「趋势预测」后台调度器计算，priority 固定 0；
        // psk 仅 YIANLINK 使用（条目级），其余协议恒 null
        return new UpstreamEndpoint(parsed.host(), parsed.port(), protocol, 0, 0,
                parsed.dohPath(), tlsServerName, entry.psk());
    }

    private FilterEngine buildFilterEngine(DnsConfig config, RuleService dynamicRules) {
        UserAwareFilterEngine.Builder builder = UserAwareFilterEngine.builder();
        DnsConfig.FilterConfig filter = config.filter();
        RuleService.Snapshot snapshot = dynamicRules.snapshot();
        List<FilterRule> dynamicRewrites = addGlobalGroups(builder, filter, snapshot.rewriteRules());
        addClientGroups(builder, filter.clients());
        addDynamicGroups(builder, snapshot, dynamicRewrites);
        // API 源子树：按 sourceId 分别编译；组 priority=-1 为纯增量，
        // 仅在既有组全部未命中时生效，不改变既有匹配语义
        if (apiRuleSources != null) {
            for (FilterRuleGroup sourceGroup : apiRuleSources.compiledGroups()) {
                builder.addGroup(sourceGroup);
            }
        }
        return builder.build();
    }

    /**
     * 全局组装配。重写规则在全局与动态规则之间做一次跨组环路检测，
     * 避免 a→b（全局）与 b→a（动态）形成客户端可触发的 CNAME 死循环。
     */
    private List<FilterRule> addGlobalGroups(UserAwareFilterEngine.Builder builder,
                                             DnsConfig.FilterConfig filter,
                                             List<FilterRule> dynamicRewrites) {
        FilterRuleGroup blocklist = FilterRuleGroup.builder("global-blocklist")
                .type(RuleGroupType.BLOCKLIST)
                .addRules(loadRules(filter.blocklistPaths(), "全局黑名单"))
                .build();
        if (blocklist.ruleCount() > 0) {
            builder.addGroup(blocklist);
        }
        FilterRuleGroup allowlist = FilterRuleGroup.builder("global-allowlist")
                .type(RuleGroupType.ALLOWLIST)
                .addRules(loadRules(filter.allowlistPaths(), "全局白名单"))
                .build();
        if (allowlist.ruleCount() > 0) {
            builder.addGroup(allowlist);
        }
        List<FilterRule> globalRewrites = loadRules(filter.rewritePaths(), "全局重写");
        List<FilterRule> allRewrites = new ArrayList<>(globalRewrites);
        allRewrites.addAll(dynamicRewrites);
        RewriteCycleDetector.SanitizeResult combined = RewriteCycleDetector.sanitize(allRewrites);
        for (String warning : combined.warnings()) {
            System.err.println("[WARN] 重写规则 " + warning);
        }
        List<FilterRule> safeGlobal = retain(globalRewrites, combined.rules());
        List<FilterRule> safeDynamic = retain(dynamicRewrites, combined.rules());
        FilterRuleGroup rewrites = FilterRuleGroup.builder("global-rewrites")
                .type(RuleGroupType.REWRITE)
                .addRules(safeGlobal)
                .build();
        logWarnings("全局重写", rewrites);
        if (rewrites.ruleCount() > 0) {
            builder.addGroup(rewrites);
        }
        return safeDynamic;
    }

    /** 只保留仍存在于全局清洗结果中的原规则，保持来源组归属。 */
    private static List<FilterRule> retain(List<FilterRule> original, List<FilterRule> safe) {
        Set<String> keys = new LinkedHashSet<>();
        for (FilterRule rule : safe) {
            keys.add(rule.dedupKey());
        }
        List<FilterRule> result = new ArrayList<>();
        for (FilterRule rule : original) {
            if (keys.contains(rule.dedupKey())) {
                result.add(rule);
            }
        }
        return List.copyOf(result);
    }

    private static void logWarnings(String label, FilterRuleGroup group) {
        for (String warning : group.warnings()) {
            System.err.println("[WARN] " + label + " " + warning);
        }
    }

    private void addClientGroups(UserAwareFilterEngine.Builder builder,
                                 List<DnsConfig.ClientRules> clients) {
        for (DnsConfig.ClientRules clientRules : clients) {
            List<FilterRuleGroup> groups = new ArrayList<>();
            FilterRuleGroup block = FilterRuleGroup.builder("client-blocklist")
                    .type(RuleGroupType.BLOCKLIST)
                    .addRules(loadRules(clientRules.blocklistPaths(), "客户端黑名单"))
                    .build();
            if (block.ruleCount() > 0) {
                groups.add(block);
            }
            FilterRuleGroup allow = FilterRuleGroup.builder("client-allowlist")
                    .type(RuleGroupType.ALLOWLIST)
                    .addRules(loadRules(clientRules.allowlistPaths(), "客户端白名单"))
                    .build();
            if (allow.ruleCount() > 0) {
                groups.add(allow);
            }
            if (!groups.isEmpty()) {
                ClientProfile profile = ClientProfile.of("client-" + clientRules.client(), groups);
                builder.addClientProfile(clientRules.client(), profile, 10);
            }
        }
    }

    private void addDynamicGroups(UserAwareFilterEngine.Builder builder,
                                  RuleService.Snapshot snapshot,
                                  List<FilterRule> safeRewrites) {
        FilterRuleGroup block = FilterRuleGroup.builder("dynamic-blocklist")
                .type(RuleGroupType.BLOCKLIST)
                .origin(com.example.dns.filter.rule.RuleOrigin.CLOUD)
                .addRules(snapshot.blockRules())
                .build();
        if (block.ruleCount() > 0) {
            builder.addGroup(block);
        }
        FilterRuleGroup allow = FilterRuleGroup.builder("dynamic-allowlist")
                .type(RuleGroupType.ALLOWLIST)
                .origin(com.example.dns.filter.rule.RuleOrigin.CLOUD)
                .addRules(snapshot.allowRules())
                .build();
        if (allow.ruleCount() > 0) {
            builder.addGroup(allow);
        }
        FilterRuleGroup rewrites = FilterRuleGroup.builder("dynamic-rewrites")
                .type(RuleGroupType.REWRITE)
                .origin(com.example.dns.filter.rule.RuleOrigin.CLOUD)
                .addRules(safeRewrites)
                .build();
        logWarnings("动态重写", rewrites);
        if (rewrites.ruleCount() > 0) {
            builder.addGroup(rewrites);
        }
    }

    static List<FilterRule> loadRules(List<String> paths, String label) {
        List<FilterRule> rules = new ArrayList<>();
        for (String path : paths) {
            Path file = Path.of(path);
            if (!Files.exists(file)) {
                System.err.println("[WARN] " + label + "规则文件不存在已跳过: " + path);
                continue;
            }
            try {
                String content = Files.readString(file, StandardCharsets.UTF_8);
                rules.addAll(RuleParser.parseList(content, path));
            } catch (IOException e) {
                System.err.println("[WARN] " + label + "规则文件读取失败已跳过: " + path
                        + " - " + e.getMessage());
            }
        }
        return rules;
    }

    static Map<String, String> flattenPluginConfig(Map<String, Object> plugins) {
        Map<String, String> flattened = new LinkedHashMap<>();
        plugins.forEach((name, value) -> flattenInto(name, value, flattened));
        return flattened;
    }

    @SuppressWarnings("unchecked")
    private static void flattenInto(String prefix, Object value, Map<String, String> out) {
        if (value instanceof Map<?, ?> map) {
            map.forEach((k, v) -> flattenInto(prefix + "." + k, v, out));
        } else if (value != null) {
            out.put(prefix, String.valueOf(value));
        }
    }

    private void printBanner(DnsConfig config) {
        System.out.println("DNS服务启动完成");
        System.out.println("当前版本：v" + buildVersion());
        String codenameTagline = releaseTagline(DnsGatewayApplication.class.getPackage().getImplementationVersion());
        if (codenameTagline != null) {
            System.out.println("----" + codenameTagline + "----");
        }
        // 横幅统一打印各协议实际监听地址（IPv6 双栈时形如 "[::]:53 (IPv6 双栈)"，见 ListenBinding.describe）。
        System.out.println("  DNS UDP  : " + (udpServer == null ? "已禁用" : ListenBinding.describe(udpServer.localAddress())));
        System.out.println("  DNS TCP  : " + (tcpServer == null ? "已禁用" : ListenBinding.describe(tcpServer.localAddress())));
        System.out.println("  DoT      : " + (dotServer == null ? "已禁用"
                : ListenBinding.describe(dotServer.localAddress()) + secureClientHint(config, "dot", config.server().dot().port())));
        System.out.println("  DoH      : " + (dohServer == null ? "已禁用"
                : ListenBinding.describe(dohServer.localAddress()) + " " + config.server().doh().path()
                + dohClientUrl(config)));
        System.out.println("  DoQ      : " + (doqServer == null ? "已禁用"
                : ListenBinding.describe(doqServer.localAddress()) + secureClientHint(config, "doq", config.server().doq().port())));
        System.out.println("  YiANLink : " + (yianLinkServer == null ? "已禁用"
                : ListenBinding.describe(yianLinkServer.localAddress())));
        System.out.println("  Web 管理 : " + (webAdmin == null ? "已禁用"
                : (config.compliance().level2Enabled()
                        && !config.web().tls().terminatedByProxy() ? "https" : "http")
                        + "://" + (config.compliance().level2Enabled()
                                ? "127.0.0.1" : config.web().bindAddress())
                        + ":" + config.web().port()
                        + (config.compliance().level2Enabled()
                                ? "（等保二级 HTTPS）" : "（明文 HTTP）")));
        System.out.println("  预测闸门 : " + (queryGuard == null ? "未启用"
                : PREDICTIVE_MAX_VIRTUAL_THREADS + " (最小安全 " + PREDICTIVE_MIN_SAFETY_THRESHOLD
                + ", jerk上限 " + PREDICTIVE_MAX_JERK_LIMIT + ")"));
        System.out.println("  上游数量 : " + config.upstreams().size()
                + "（查询方式: " + config.upstream().strategy() + "）"
                + "，插件数量: " + plugins.size()
                + "，缓存: " + (config.cache().enabled()
                ? "启用[" + cacheEngineLabel() + "](" + config.cache().maxEntries() + " 条)" : "禁用"));
        System.out.println("  域名分流 : " + config.domainRouting().size()
                + " 条规则（精确/通配符 → 指定上游）");
        System.out.println("  本地Zone : " + describeLocalZone());
        // v1.1.0-Beta3：JSONL 通道移除后查询日志统一 SQLite 落盘（query_logs 表）
        System.out.println("  查询日志 : " + (queryLog == null ? "禁用"
                : sqliteStorage != null
                    ? "SQLite <dataDir>/yiandns.db:query_logs，保留 "
                        + config.storage().queryLogRetention()
                    : "纯内存（SQLite 不可用，重启即清空）"));
        System.out.println("  审计日志 : " + (sqliteStorage == null
                ? "未持久化" : "SQLite <dataDir>/yiandns.db:audit_logs，保留 "
                        + config.storage().auditLogRetention()));
        if (config.compliance().level2Enabled()) {
            System.out.println("            访问日志保留已切换为 180 天（等保二级）");
            System.out.println("            审计日志保留已切换为 180 天（等保二级）");
        }
    }

    /** 启动横幅：本地 Zone 加载概况与热更新状态。 */
    private String describeLocalZone() {
        ZoneManager manager = zoneManager;
        if (manager == null) {
            return "未启用";
        }
        ZoneSnapshot snapshot = manager.snapshot();
        if (snapshot.zoneCount() == 0) {
            return "未加载（" + manager.zonesDirectory() + "）";
        }
        return snapshot.zoneCount() + " 个区 / " + snapshot.recordCount() + " 条记录 / "
                + snapshot.viewCount() + " 个视图"
                + (manager.watching() ? "（热更新已启用）" : "（热更新未启用）");
    }

    /** 安全传输客户端提示：配置了对外域名时输出 " → 域名:端口"，便于运维直接复制给客户端。 */
    private String secureClientHint(DnsConfig config, String transport, int port) {
        String hostname = config.server().hostname();
        if (hostname.isBlank()) {
            return "";
        }
        return " → " + hostname + ":" + port + " (" + transport.toUpperCase(Locale.ROOT) + ")";
    }

    /** DoH 客户端 URL：https://hostname[:port]/path（端口 443 省略）。 */
    private String dohClientUrl(DnsConfig config) {
        String hostname = config.server().hostname();
        if (hostname.isBlank()) {
            return "";
        }
        int port = config.server().doh().port();
        String authority = port == 443 ? hostname : hostname + ":" + port;
        return " → https://" + authority + config.server().doh().path();
    }

    /** 解析 main 参数：优先 args[0] 指定的配置文件，否则依次探测默认文件，全部缺失时使用内置默认配置。 */
    static List<Path> resolveConfigFiles(String[] args) {
        if (args != null && args.length > 0 && args[0] != null && !args[0].isBlank()) {
            return List.of(Path.of(args[0]));
        }
        List<Path> found = new ArrayList<>();
        for (String name : DEFAULT_CONFIG_FILES) {
            Path candidate = Path.of(name);
            if (Files.exists(candidate)) {
                found.add(candidate);
            }
        }
        return List.copyOf(found);
    }


    static String buildVersion() {
        String version = DnsGatewayApplication.class.getPackage().getImplementationVersion();
        if (version == null) {
            return "development";
        }
        String codename = releaseCodename(version);
        return codename == null ? version : version + " " + codename;
    }

    /** 版本号落在发行版代号覆盖区间（1.0.0 → 1.2.20）时返回代号，否则返回 null。 */
    static String releaseCodename(String version) {
        if (version == null || version.isBlank()) {
            return null;
        }
        int dash = version.indexOf('-');
        String core = dash >= 0 ? version.substring(0, dash) : version;
        String[] parts = core.split("\\.");
        if (parts.length != 3) {
            return null;
        }
        try {
            int major = Integer.parseInt(parts[0].trim());
            int minor = Integer.parseInt(parts[1].trim());
            int patch = Integer.parseInt(parts[2].trim());
            boolean inRange = major == 1 && (minor < 2 || (minor == 2 && patch <= 20));
            return inRange ? RELEASE_CODENAME : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** 版本号落在发行版代号覆盖区间时返回该代号配套的标语，否则返回 null。 */
    static String releaseTagline(String version) {
        return releaseCodename(version) == null ? null : RELEASE_CODENAME_TAGLINE;
    }

    public static void main(String[] args) {
        DnsGatewayApplication app = builder()
                .configFiles(resolveConfigFiles(args))
                .gracePeriodMs(500)
                .build();
        Runtime.getRuntime().addShutdownHook(new Thread(app::close, "dns-gateway-shutdown"));
        try {
            app.start();
        } catch (ConfigValidationException e) {
            System.err.println("配置校验失败，服务未启动：");
            e.errors().forEach(err -> System.err.println("  - " + err.path() + ": " + err.message()));
            System.exit(EXIT_CONFIG_ERROR);
        } catch (PortInUseException e) {
            System.err.println("端口被占用，服务未启动：" + e.getMessage());
            System.err.println("请停止占用该端口的进程（如其他 DNS 服务）或修改配置中的端口后重试。");
            System.exit(EXIT_PORT_IN_USE);
        } catch (GatewayStartupException e) {
            System.err.println("启动失败：" + e.getMessage());
            if (e.getCause() != null) {
                e.getCause().printStackTrace();
            }
            System.exit(EXIT_STARTUP_FAILURE);
        } catch (Exception e) {
            System.err.println("启动失败（未预期异常）：" + e.getMessage());
            e.printStackTrace();
            System.exit(EXIT_STARTUP_FAILURE);
        }
        // 主线程让位：查询在 UDP/TCP 接受线程与虚拟线程上执行，
        // SIGINT/Ctrl+C 触发 shutdown hook → close() 优雅关闭后进程退出。
        try {
            Thread.currentThread().join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public static final class Builder {

        private List<Path> configFiles = List.of();
        private Path ruleFilePath;
        private long gracePeriodMs = 500;
        private boolean exitOnShutdown = true;

        public Builder configFiles(List<Path> configFiles) {
            this.configFiles = configFiles == null ? List.of() : configFiles;
            return this;
        }

        public Builder ruleFilePath(Path ruleFilePath) {
            this.ruleFilePath = ruleFilePath;
            return this;
        }

        public Builder gracePeriodMs(long gracePeriodMs) {
            this.gracePeriodMs = Math.max(0, gracePeriodMs);
            return this;
        }

        /** 是否在“关闭服务”后退出 JVM；测试/嵌入模式可关闭。 */
        public Builder exitOnShutdown(boolean exitOnShutdown) {
            this.exitOnShutdown = exitOnShutdown;
            return this;
        }

        public DnsGatewayApplication build() {
            return new DnsGatewayApplication(this);
        }
    }

    /** 启动失败基类：包装底层 IO/绑定异常，main 据此选择退出码。 */
    public static class GatewayStartupException extends RuntimeException {

        public GatewayStartupException(String message) {
            super(message);
        }

        public GatewayStartupException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** 端口占用：UDP/TCP/Web 绑定失败时抛出，退出码 EXIT_PORT_IN_USE。 */
    public static final class PortInUseException extends GatewayStartupException {

        public PortInUseException(String transport, int port, Throwable cause) {
            super(transport + " 端口 " + port + " 绑定失败（可能已被占用）: " + cause.getMessage(), cause);

        }
    }

    /** 插件上下文：提供 flatten 后的插件配置与标准输出日志。 */
    static final class SimplePluginContext implements PluginContext {

        private final Map<String, String> config;

        SimplePluginContext(Map<String, String> config) {
            this.config = Map.copyOf(config);
        }

        @Override
        public Map<String, String> pluginConfig() {
            return config;
        }

        @Override
        public void log(String message) {
            System.out.println("[plugin] " + message);
        }
    }

}