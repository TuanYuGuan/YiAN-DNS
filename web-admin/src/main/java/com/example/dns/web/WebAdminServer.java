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

package com.example.dns.web;

import com.example.dns.cache.DnsCache;
import com.example.dns.config.DnsConfig;
import com.example.dns.config.DnsConfigManager;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.plugin.DnsPlugin;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.auth.LoginRateLimiter;
import com.example.dns.web.controller.AuthController;
import com.example.dns.web.controller.ConfigController;
import com.example.dns.web.controller.ConnectionsController;
import com.example.dns.web.controller.DdnsController;
import com.example.dns.web.controller.LogQueryController;
import com.example.dns.web.controller.MaintenanceController;
import com.example.dns.web.controller.MetricsController;
import com.example.dns.web.controller.PerformanceMetricsController;
import com.example.dns.web.controller.PluginController;
import com.example.dns.web.controller.QueryLogController;
import com.example.dns.web.controller.RuleController;
import com.example.dns.web.controller.LicenseController;
import com.example.dns.web.controller.MetricsPredictController;
import com.example.dns.web.controller.StatusController;
import com.example.dns.web.controller.SystemController;
import com.example.dns.web.controller.SystemInfoController;
import com.example.dns.web.controller.TrafficStatsController;
import com.example.dns.web.controller.UpstreamController;
import com.example.dns.web.controller.UserController;
import com.example.dns.web.controller.ZoneController;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.example.dns.web.http.WebTlsContext;
import com.example.dns.web.license.ApiLicenseClient;
import com.example.dns.web.license.ApiRuleSourceManager;
import com.example.dns.web.license.LicenseSettingsStore;
import com.example.dns.web.license.TelemetryReporter;
import com.example.dns.zone.ZoneManager;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Web 管理端服务器：JDK HttpServer + 虚拟线程执行器，承载全部 REST API 与静态页面草案。
 * 与 DNS 数据面端口完全分离——独立端口、独立线程池，管理面故障不影响查询路径。
 */
public final class WebAdminServer implements AdminServer {

    private final InetSocketAddress bindAddress;
    private final DnsConfigManager configManager;
    private final MetricsRegistry metrics;
    private final PerformanceMetrics performanceMetrics;
    private final QueryLogService queryLog;
    private final List<DnsPlugin> plugins;
    private final AuthService auth;
    private final RuleService ruleService;
    private final ZoneManager zoneManager;
    private final LicenseComponents license;
    private final DnsCache cache;
    private final ConnectionsTracker connectionTracker;
    private final Runnable restartHandler;
    private final Runnable shutdownHandler;
    private final UpstreamStateResetter upstreamStateResetter;
    private final com.example.dns.storage.SqlitePersistenceService sqlitePersistence;
    /** MLP 流量趋势预测只读端口（dns-proxy 装配注入；null 时预测接口 503）。 */
    private final com.example.dns.web.PredictionSource predictionSource;
    /** AI Engine 运行时门面（可为 null：未装配时/status 降级端点仍注册）。 */
    private final AiEngineFacade aiEngine;

    private final Executor executor;
    /** Zone 写锁注入（测试用）；null 时 start() 自建。 */
    private final ReentrantLock zoneWriteLock;
    /** 是否强制首次改密（生产装配开启；默认 false 保证旧行为不变）。 */
    private final boolean enforceInitialPasswordChange;
    /** 历史登录频控（测试注入；null 时 start 自建 60s 策略）。 */
    private final LoginRateLimiter loginLimiter;
    /** 等保二级登录频控（测试注入；null 时 start 自建 300s + 账号维度）。 */
    private final LoginRateLimiter complianceLoginLimiter;
    private final long startedAtEpochMs = System.currentTimeMillis();
    private HttpServer server;

    private WebAdminServer(Builder builder) {
        this.bindAddress = builder.bindAddress;
        this.zoneWriteLock = builder.zoneWriteLock;
        this.configManager = Objects.requireNonNull(builder.configManager, "configManager");
        this.metrics = Objects.requireNonNull(builder.metrics, "metrics");
        this.performanceMetrics = builder.performanceMetrics;
        this.queryLog = builder.queryLog;
        this.plugins = builder.plugins == null ? List.of() : List.copyOf(builder.plugins);
        this.auth = builder.auth;
        this.ruleService = builder.ruleService;
        this.zoneManager = builder.zoneManager;
        this.license = builder.license;
        this.cache = builder.cache;
        this.connectionTracker = builder.connectionTracker;
        this.restartHandler = builder.restartHandler;
        this.shutdownHandler = builder.shutdownHandler;
        this.upstreamStateResetter = builder.upstreamStateResetter;
        this.sqlitePersistence = builder.sqlitePersistence;
        this.predictionSource = builder.predictionSource;
        this.aiEngine = builder.aiEngine;

        this.executor = builder.executor != null ? builder.executor
                : java.util.concurrent.Executors.newThreadPerTaskExecutor(
                        Thread.ofVirtual().name("web-admin-", 0).factory());
        this.enforceInitialPasswordChange = builder.enforceInitialPasswordChange;
        this.loginLimiter = builder.loginLimiter;
        this.complianceLoginLimiter = builder.complianceLoginLimiter;
    }

    public static Builder builder(InetSocketAddress bindAddress) {
        return new Builder(bindAddress);
    }

    @Override
    public void start() throws IOException {
        DnsConfig.WebConfig webConfig = configManager.current().web();
        boolean level2Startup = configManager.current().compliance().level2Enabled();
        // P0-5：确保嵌入式测试/装配也按当前配置快照启用审计防删改语义（生产装配同源）
        if (sqlitePersistence != null) {
            sqlitePersistence.setComplianceEnabledSupplier(
                    () -> configManager.current().compliance().level2Enabled());
        }
        // P1-H1（fail-closed）：审计服务与多用户体系初始化上移到任何监听资源创建之前——
        // 合规开启且关键组件缺失时必须在端口绑定前拒绝管理面启动（不泄漏 socket），
        // DNS 查询服务不受影响；合规关闭时初始化时点前移不改变任何既有行为。
        final com.example.dns.storage.AuditLogService auditLog =
                sqlitePersistence == null ? null : sqlitePersistence.auditLog();
        // 多用户体系：SQLite 已启用时初始化用户存储与默认管理员，并装配凭据/API Token 校验；
        // 初始化失败返回 null（合规关闭 → 降级旧单账号；合规开启 → 下方 fail-closed 拒绝启动）
        final com.example.dns.web.auth.UserService userService = initMultiUser(auth, auditLog);
        if (level2Startup) {
            java.util.List<String> missing = new java.util.ArrayList<>(3);
            if (sqlitePersistence == null) {
                missing.add("SQLite 持久化（sqlitePersistence）");
            }
            if (auditLog == null) {
                missing.add("审计服务（auditLog）");
            }
            if (userService == null) {
                missing.add("多用户体系（userService）");
            }
            if (!missing.isEmpty()) {
                String detail = String.join("、", missing);
                // [FATAL] 只回显组件名与通用修复方向：不回显数据目录路径/连接串/密码
                System.err.println("[FATAL] 等保二级合规已开启，管理面拒绝启动（fail-closed）："
                        + "缺失组件=" + detail);
                System.err.println("[FATAL] 修复方向：请检查 storage.dataDir 数据目录的"
                        + "路径、磁盘空间与文件权限（底层原因见上方日志），修复后重启服务。");
                System.err.println("[FATAL] DNS 查询服务不受影响；组件恢复前管理面不提供"
                        + "任何登录、配置修改或写操作入口。");
                throw new ComplianceComponentsMissingException(
                        "等保二级合规已开启，管理面拒绝启动（fail-closed）：缺失组件=" + detail);
            }
        }
        InetSocketAddress effectiveBind = bindAddress;
        boolean builtInHttps = false;
        boolean proxyTls = false;
        if (level2Startup) {
            // 等保二级：管理面仅监听回环，避免 TLS 之外的管理面直接暴露公网
            if (!isLoopbackBind(bindAddress)) {
                System.err.println("[WARN] 等保二级合规要求管理面仅监听回环：web.bindAddress="
                        + bindAddress.getHostString() + " 已强制改为 127.0.0.1");
                effectiveBind = new InetSocketAddress("127.0.0.1", bindAddress.getPort());
            }
            DnsConfig.WebTlsConfig tls = webConfig.tls();
            if (tls.terminatedByProxy()) {
                proxyTls = true;
            } else {
                if (!tls.configured()) {
                    throw new IOException("等保二级合规已开启，但未配置管理面证书："
                            + "请设置 web.tls.certFile 与 web.tls.keyFile，"
                            + "或启用 web.tls.terminatedByProxy=true 使用前置反代终结 TLS");
                }
                SSLContext sslContext;
                try {
                    sslContext = WebTlsContext.create(Path.of(tls.certFile()),
                            Path.of(tls.keyFile()));
                } catch (WebTlsContext.TlsConfigException e) {
                    // 异常消息已脱敏（不含私钥内容），可直接写启动日志
                    throw new IOException("管理面 HTTPS 启动失败：" + e.getMessage());
                }
                HttpsServer httpsServer = HttpsServer.create(effectiveBind, 0);
                httpsServer.setHttpsConfigurator(new HttpsConfigurator(sslContext));
                server = httpsServer;
                builtInHttps = true;
            }
        }
        if (server == null) {
            server = HttpServer.create(effectiveBind, 0);
        }
        // B2：归纳启动时监听器形态——内置 HTTPS 为安全态；明文 HttpServer 是否安全
        // 还需看反代模式（terminatedByProxy=true 时 XFP 校验随合规开启即时生效，
        // 监听器无需重建，属合法热切换路径）。闸门 A/B 以此 + 反代配置动态判定。
        final boolean builtInHttpsListener = builtInHttps;
        server.setExecutor(executor);
        // 安全事件审计过滤器：401（登录失败）/403（越权探测）/防刷告警写入审计 VIP 通道；
        // 未启用持久化时为 null，全部埋点退化为无操作。
        // H5：注入合规开关与可信反代白名单（复用 web.tls.trustedProxies）——
        // 合规开启时 clientIp 解析 XFF 真实客户端 IP，关闭时直接 remote（历史行为）
        final com.example.dns.web.auth.SecurityAuditFilter securityAudit =
                auditLog == null ? null
                        : new com.example.dns.web.auth.SecurityAuditFilter(auditLog, auth,
                        () -> configManager != null
                                && configManager.current().compliance().level2Enabled(),
                        () -> configManager == null
                                ? List.of()
                                : configManager.current().web().tls().trustedProxies());
        HttpRouter router = securityAudit == null
                ? new HttpRouter(auth)
                : new HttpRouter(auth, true, securityAudit);
        if (enforceInitialPasswordChange) {
            router.enforcePasswordChange(true);
        }
        // 细粒度权限服务：读 sys_user_permissions 覆盖 + 角色默认回退（未启用多用户时为 null）
        // H8：注入合规开关——开启时 AUDIT 面按特例矩阵判定（VIEWER 彻底失去审计读）
        com.example.dns.web.auth.PermissionService permissionService =
                sqlitePersistence != null
                        ? new com.example.dns.web.auth.PermissionService(
                        sqlitePersistence.userStore(), auditLog,
                        () -> configManager != null
                                && configManager.current().compliance().level2Enabled())
                        : null;
router.permissionService(permissionService);
        // 等保二级 Web 安全策略：每次请求读取当前配置快照（开关切换即时生效）。
        // B2 四参版：闸门 B 安全态 = 启动内置 HTTPS 或当前为反代模式（XFP 校验即时
        // 生效）；两者皆无（裸明文）且合规开启 → 全请求 fail-closed 403
        router.securityPolicy(
                () -> configManager.current().compliance().level2Enabled()
                        && configManager.current().web().tls().hstsEnabled(),
                () -> configManager.current().compliance().level2Enabled()
                        && configManager.current().web().tls().terminatedByProxy(),
                () -> configManager.current().compliance().level2Enabled()
                        && !(builtInHttpsListener
                        || configManager.current().web().tls().terminatedByProxy()),
                () -> configManager.current().web().tls().trustedProxies());
        // 等保二级开关：每次登录/会话校验读取当前配置快照，切换不重启、不影响在途查询
        final BooleanSupplier level2 = () -> configManager != null
                && configManager.current().compliance().level2Enabled();
        if (auth != null) {
            auth.setComplianceProvider(level2);
        }
        final LoginRateLimiter legacyIpLimiter = loginLimiter != null
                ? loginLimiter : new LoginRateLimiter();
        final LoginRateLimiter complianceLimiter = complianceLoginLimiter != null
                ? complianceLoginLimiter
                : new LoginRateLimiter(LoginRateLimiter.DEFAULT_MAX_FAILURES,
                        LoginRateLimiter.COMPLIANCE_WINDOW_MS, true, true);
        if (userService != null) {
            new AuthController(auth, auditLog, securityAudit, legacyIpLimiter,
                    new LoginRateLimiter(), complianceLimiter, userService,
                    permissionService, level2).register(router);
            new UserController(userService, permissionService, securityAudit, level2)
                    .register(router);
        } else {
            new AuthController(auth, auditLog, securityAudit, legacyIpLimiter,
                    new LoginRateLimiter(), complianceLimiter, null, null, level2)
                    .register(router);
        }
        new StatusController(configManager, auth, startedAtEpochMs,
                true, bindAddress.getAddress().getHostAddress(), portOrNull(), cache).register(router);
        new QueryLogController(queryLog).register(router);
        // P1-8：规则写操作审计（成功/拒绝双路，URL 脱敏+删除前值；仅合规开启记录）
        new RuleController(ruleService, auditLog, securityAudit, level2).register(router);
        if (license != null) {
            // v1 授权状态 + 上游拦截源（组件由网关装配注入；缺省不挂载）
            new LicenseController(license.settings(), license.client(), license.sources(),
                    license.reporter(), license.autoUpdater(),
                    auditLog, securityAudit, level2)
                    .register(router);
        }
        new PluginController(plugins).register(router);
        // B2 闸门 A：合规开关不得在「裸明文」监听上运行时开启——
        // 内置 HTTPS 启动（builtInHttpsListener）或目标配置为反代模式（见 ConfigController
        // 内按目标 terminatedByProxy 判定，XFP 即时生效）均可开；其余拒绝并提示重启监听
        new ConfigController(configManager, auth, auditLog, () -> builtInHttpsListener)
                .register(router);
        new MetricsController(metrics, queryLog, connectionTracker).register(router);
        new PerformanceMetricsController(performanceMetrics).register(router);
        // MLP 流量趋势预测：实时快照 + 最近 24h 预测历史（引擎/SQLite 未注入时对应端点 503）
        new MetricsPredictController(predictionSource, sqlitePersistence).register(router);
        // 流量看板：GET /api/v1/stats（24h 小时真实解析量 + 客户端 IP Top5；未启用 SQLite 时 503）
        new TrafficStatsController(sqlitePersistence).register(router);
        new ConnectionsController(connectionTracker).register(router);
        new MaintenanceController(queryLog, metrics, performanceMetrics,
                sqlitePersistence, auth, auditLog).register(router);
        new SystemController(restartHandler, shutdownHandler, auth, auditLog).register(router);
        new SystemInfoController().register(router);
        new UpstreamController(upstreamStateResetter).register(router);
        // AI Engine：状态/云端版本透传/立即对齐（facade 未装配时端点降级 200，不 404）
        // P1-8：立即对齐（触发类写操作）纳入审计 AI_ENGINE_CHECK[_REJECTED]，仅合规开启记录
        new com.example.dns.web.controller.AiEngineController(aiEngine, auditLog,
                securityAudit, level2).register(router);

        // 本地 Zone：状态查询 + .zone 文件上传（ZoneManager 为空时接口返回 503）
        // DDNS：Basic 鉴权动态更新 A/AAAA（与 ZoneController 共享同一把 Zone 写锁，防并发写同一文件）
        // 写锁可注入（测试用）：占住注入锁即可端到端验证 503 SERVICE_BUSY 防死锁降级
        ReentrantLock zoneWriteLock = this.zoneWriteLock != null
                ? this.zoneWriteLock : new ReentrantLock();
        new ZoneController(zoneManager, zoneWriteLock, auditLog, auth).register(router);
        new DdnsController(zoneManager, configManager, zoneWriteLock,
                auditLog, securityAudit, userService, permissionService).register(router);
        // 综合日志：操作/错误/运行/慢日志查询 + 运行时阈值设置（持久化未启用时 503）
        // H7：securityAudit 注入——审计高危清空参数非法拒绝留痕（POLICY_REJECTED）
        new LogQueryController(sqlitePersistence, auth, securityAudit).register(router);
        router.anonymous("GET", "/", this::dashboard);
        router.anonymous("GET", "/index.html", this::dashboard);
        // 防搜索引擎抓取（双保险之一）：robots.txt 全量 Disallow，与全站
        // X-Robots-Tag 响应头互补（头的优先级更高，robots.txt 兜底老爬虫）
        router.anonymous("GET", "/robots.txt", this::robotsTxt);
        server.createContext("/assets/", exchange -> {
            if (!router.applySecurity(exchange)) {
                return;
            }
            staticAsset(exchange);
        });
        server.createContext("/", exchange -> {
            if (!router.applySecurity(exchange)) {
                return;
            }
            router.dispatch(exchange);
        });
        server.start();
        if (builtInHttps) {
            System.out.println("[INFO] 管理面已启用 HTTPS: https://"
                    + effectiveBind.getHostString() + ":" + portOrNull()
                    + "（HSTS " + (webConfig.tls().hstsEnabled() ? "on" : "off") + "）");
        } else if (proxyTls) {
            System.out.println("[INFO] 管理面已启用前置反代 TLS 模式：HTTP 仅监听 "
                    + effectiveBind.getHostString() + ":" + portOrNull()
                    + "，要求 X-Forwarded-Proto: https");
        } else {
            System.err.println("[WARN] 管理面当前为明文 HTTP（等保二级合规未开启）");
        }
    }

    /** 绑定地址是否为回环（仅合规开启时用于强制回环判定）。 */
    private static boolean isLoopbackBind(InetSocketAddress address) {
        if (address.getAddress() != null) {
            return address.getAddress().isLoopbackAddress();
        }
        String host = address.getHostString();
        return "localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host)
                || "::1".equals(host);
    }

    private int portOrNull() {
        return server == null ? bindAddress.getPort() : server.getAddress().getPort();
    }

    @Override
    public void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    /**
     * 初始化多用户体系：SQLite 已启用且注入认证服务/配置时，确保默认管理员存在，
     * 并为 {@link AuthService} 装配凭据校验与 API Token 校验端口。失败降级为单账号。
     */
    private com.example.dns.web.auth.UserService initMultiUser(
            com.example.dns.web.auth.AuthService authService,
            com.example.dns.storage.AuditLogService auditLog) {
        if (sqlitePersistence == null || authService == null || configManager == null) {
            return null;
        }
        try {
            com.example.dns.storage.UserStoreService userStore = sqlitePersistence.userStore();
            var web = configManager.current().web();
            // config 中的管理员密码可能是哈希（迁移后）或明文（迁移前/未启用迁移）：
            // hashOrKeep 保证已哈希值不被二次哈希
            String passwordHash =
                    com.example.dns.web.auth.PasswordHasher.hashOrKeep(web.adminPassword());
            userStore.ensureDefaultAdmin(web.adminUsername(), passwordHash, "SUPER_ADMIN");
            com.example.dns.web.auth.UserService service =
                    new com.example.dns.web.auth.UserService(userStore, auditLog, configManager);
            // P1-6：内置管理员停用/改名后立即失效其全部内存会话（Token 由 active 复验拒绝）
            service.setSessionInvalidator(authService::invalidateOtherSessions);
            authService.useCredentialVerifier(service);
            authService.useApiTokenVerifier(service);
            return service;
        } catch (Exception e) {
            if (configManager != null && configManager.current().compliance().level2Enabled()) {
                // P1-H1：合规开启时不得静默降级——返回 null 将触发 start() 的 fail-closed
                // 拒绝启动；不回显底层异常消息（可能含数据目录路径），仅留异常类型供定位
                System.err.println("[ERROR] 多用户体系初始化失败（等保合规开启，"
                        + "管理面将拒绝启动）: " + e.getClass().getSimpleName());
            } else {
                System.err.println("[WARN] 多用户体系初始化失败，降级为单账号登录: "
                        + e.getMessage());
            }
            return null;
        }
    }

    /**
     * P1-H1 合规 fail-closed：{@code compliance.level2Enabled=true} 但关键组件
     * （SQLite 持久化 / 审计服务 / 多用户体系）任一缺失时，{@link #start()} 在创建
     * 任何监听资源之前抛出本异常——管理面拒绝启动，DNS 查询服务不受影响。
     *
     * <p>消息只含组件名与修复方向，不回显连接串、密码或数据目录路径。
     * 合规关闭时永不抛出（历史降级行为完全保留）。</p>
     */
    public static final class ComplianceComponentsMissingException extends IOException {

        public ComplianceComponentsMissingException(String message) {
            super(message);
        }
    }

    public int port() {
        return server == null ? bindAddress.getPort() : server.getAddress().getPort();
    }

    /** 实际绑定地址（启动后取 HttpServer 绑定结果，含 IPv6；未启动时回退配置值）。 */
    public InetSocketAddress localAddress() {
        return server == null ? bindAddress : server.getAddress();
    }

    public AuthService auth() {
        return auth;
    }

    public RuleService ruleService() {
        return ruleService;
    }

    private void dashboard(com.sun.net.httpserver.HttpExchange exchange,
                           java.util.Map<String, String> query) throws IOException {
        String html;
        try (InputStream in = WebAdminServer.class.getResourceAsStream("/static/index.html")) {
            html = in == null ? "<h1>DNS Web Admin</h1>" : new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        HttpRouter.respond(exchange, 200, html, "text/html; charset=utf-8");
    }

    /**
     * robots.txt（防搜索引擎抓取双保险之一）：全量 Disallow，MIME 固定 text/plain。
     * 资源缺失时仍返回同内容的兜底声明——绝不能因资源丢失让爬虫拿到 404 后按“无限制”抓取。
     */
    private void robotsTxt(com.sun.net.httpserver.HttpExchange exchange,
                           java.util.Map<String, String> query) throws IOException {
        String body;
        try (InputStream in = WebAdminServer.class.getResourceAsStream("/static/robots.txt")) {
            body = in == null ? "User-agent: *\nDisallow: /\n"
                    : new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        HttpRouter.respond(exchange, 200, body, "text/plain; charset=utf-8");
    }

    private void staticAsset(com.sun.net.httpserver.HttpExchange exchange) throws IOException {
        // 安全响应头（X-Robots-Tag 等）与 Router 链路同口径：静态资源分支不经 dispatch，须单独注入
        HttpRouter.applySecurityHeaders(exchange);
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            HttpRouter.respondJson(exchange, 404, ApiError.of("NOT_FOUND", "未知资源"));
            return;
        }
        String path = exchange.getRequestURI().getPath();
        if (!path.matches("/assets/[A-Za-z0-9._-]+")) {
            HttpRouter.respondJson(exchange, 404, ApiError.of("NOT_FOUND", "非法资源路径"));
            return;
        }
        byte[] bytes;
        try (InputStream in = WebAdminServer.class.getResourceAsStream("/static" + path)) {
            if (in == null) {
                HttpRouter.respondJson(exchange, 404, ApiError.of("NOT_FOUND", "资源不存在: " + path));
                return;
            }
            bytes = in.readAllBytes();
        }
        String contentType = path.endsWith(".js") ? "application/javascript; charset=utf-8"
                : path.endsWith(".css") ? "text/css; charset=utf-8"
                : "application/octet-stream";
        exchange.getResponseHeaders().add("Cache-Control", "public, max-age=31536000, immutable");
        exchange.getResponseHeaders().add("Content-Type", contentType);
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    /**
     * 授权与上游拦截源组件组（网关装配注入）。
     *
     * @param settings    授权设置存储（API Key / 遥测开关）
     * @param client      API-Server 客户端（授权查询 / 目录拉取 / 遥测）
     * @param sources     上游拦截源管理器（开关 / 缓存 / 热替换）
     * @param reporter    遥测上报器（“立即上报”端点用）；为空时该端点返回 503
     * @param autoUpdater 上游拦截源自动更新调度器（开关+周期端点用）；为空时
     *                    GET auto-update 回显默认、PUT/refresh 返回 503
     */
    public record LicenseComponents(LicenseSettingsStore settings, ApiLicenseClient client,
                                    ApiRuleSourceManager sources,
                                    TelemetryReporter reporter,
                                    com.example.dns.web.license.ApiAutoUpdater autoUpdater) {

        /** 兼容构造：无遥测上报器与自动更新调度。 */
        public LicenseComponents(LicenseSettingsStore settings, ApiLicenseClient client,
                                 ApiRuleSourceManager sources) {
            this(settings, client, sources, null, null);
        }

        /** 兼容构造：无自动更新调度。 */
        public LicenseComponents(LicenseSettingsStore settings, ApiLicenseClient client,
                                 ApiRuleSourceManager sources, TelemetryReporter reporter) {
            this(settings, client, sources, reporter, null);
        }
    }

    /**
     * AI Engine 运行时门面（网关装配注入；解耦 web-admin 对 dns-proxy 类型的依赖）。
     *
     * <p>全部字段由 dns-proxy 侧以 lambda 闭包捕获更新器/配置引用——web-admin 模块
     * 仅消费 {@link java.util.function.Supplier} 抽象，不出现 dga 包类型。
     * 组件 {@code null} 时端点降级（status 报 {@code available:false}，
     * versions 返回空表）。</p>
     *
     * @param status       运行态快照（engineEnabled/threshold/pinnedVersion/
     *                     localModelVersion/allowlistCount/allowlistLastSyncAt）
     * @param versionsJson 云端特征库版本列表原始 JSON（never-null 约定：失败返回空表）
     * @param triggerCheck 异步触发一轮版本/白名单对齐（管理端“应用”后立即生效；可 null）
     */
    public record AiEngineFacade(java.util.function.Supplier<java.util.Map<String, Object>> status,
                                 java.util.function.Supplier<String> versionsJson,
                                 Runnable triggerCheck) {

        /** 两参便捷构造：无显式触发（周期自然对齐）。 */
        public AiEngineFacade(java.util.function.Supplier<java.util.Map<String, Object>> status,
                              java.util.function.Supplier<String> versionsJson) {
            this(status, versionsJson, null);
        }
    }

    public static final class Builder {

        private final InetSocketAddress bindAddress;
        private DnsConfigManager configManager;
        private MetricsRegistry metrics;
        private PerformanceMetrics performanceMetrics;
        private QueryLogService queryLog;
        private List<DnsPlugin> plugins;
        private AuthService auth;
        private RuleService ruleService;
        private ZoneManager zoneManager;
        private LicenseComponents license;
        private DnsCache cache;
        private ConnectionsTracker connectionTracker;
        private Executor executor;
        private Consumer<RuleService> engineRebuilder;
        private Runnable restartHandler;
        private Runnable shutdownHandler;
        private UpstreamStateResetter upstreamStateResetter;
        private com.example.dns.storage.SqlitePersistenceService sqlitePersistence;
        private com.example.dns.web.PredictionSource predictionSource;
        private AiEngineFacade aiEngine;
        private ReentrantLock zoneWriteLock;
        private boolean enforceInitialPasswordChange;
        private LoginRateLimiter loginLimiter;
        private LoginRateLimiter complianceLoginLimiter;

        /**
         * 注入 Zone 写锁（测试用）：缺省自建；注入后 ZoneController 与 DdnsController
         * 共享该锁，测试占住它即可端到端验证 503 SERVICE_BUSY 防死锁降级。
         */
        public Builder zoneWriteLock(ReentrantLock value) {
            this.zoneWriteLock = value;
            return this;
        }

        /**
         * 是否强制默认管理员首次登录改密（生产装配开启）。
         * 默认 false：测试/旧装配行为完全不变（不改密闸门不生效）。
         *
         * @param value true 开启首次登录强制改密
         * @return this
         */
        public Builder enforceInitialPasswordChange(boolean value) {
            this.enforceInitialPasswordChange = value;
            return this;
        }

        /**
         * 注入登录频控实例（测试用）：历史策略与等保二级策略各一个。
         * 生产不注入，由 start() 按默认参数自建。
         *
         * @param legacy      历史 IP 频控（60s）
         * @param compliance  等保二级频控（300s + 账号维度）
         * @return this
         */
        public Builder loginLimiters(LoginRateLimiter legacy, LoginRateLimiter compliance) {
            this.loginLimiter = legacy;
            this.complianceLoginLimiter = compliance;
            return this;
        }

        private Builder(InetSocketAddress bindAddress) {
            this.bindAddress = bindAddress;
        }

        /**
         * SQLite 持久化服务（统计数据/解析日志/操作日志）。
         * 为 null 时相关接口 503、审计注入自动跳过，行为与未启用持久化完全一致。
         */
        public Builder sqlitePersistence(com.example.dns.storage.SqlitePersistenceService value) {
            this.sqlitePersistence = value;
            return this;
        }

        /**
         * MLP 流量趋势预测只读端口（dns-proxy 侧 {@code TrafficPredictionService} 实现注入）。
         * 为 null 时 {@code /api/v1/metrics/predict} 返回 503 PREDICTION_UNAVAILABLE。
         */
        public Builder predictionSource(com.example.dns.web.PredictionSource value) {
            this.predictionSource = value;
            return this;
        }

        /** AI Engine 运行时门面（网关装配；null=端点降级不挂载失败）。 */
        public Builder aiEngine(AiEngineFacade value) {
            this.aiEngine = value;
            return this;
        }

        public Builder configManager(DnsConfigManager configManager) {
            this.configManager = configManager;
            return this;
        }

        public Builder metrics(MetricsRegistry metrics) {
            this.metrics = metrics;
            return this;
        }

        /** 首页性能与质量指标（峰值 QPS / P 分位 / 解析失败）；为空时接口返回空快照。 */
        public Builder performanceMetrics(PerformanceMetrics performanceMetrics) {
            this.performanceMetrics = performanceMetrics;
            return this;
        }

        public Builder queryLog(QueryLogService queryLog) {
            this.queryLog = queryLog;
            return this;
        }

        public Builder plugins(List<DnsPlugin> plugins) {
            this.plugins = plugins;
            return this;
        }

        public Builder auth(AuthService auth) {
            this.auth = auth;
            return this;
        }

        public Builder ruleService(RuleService ruleService) {
            this.ruleService = ruleService;
            return this;
        }

        /** 本地 Zone 管理器；为空时 /api/v1/zones/* 返回 503（DNS 端未启用）。 */
        public Builder zoneManager(ZoneManager zoneManager) {
            this.zoneManager = zoneManager;
            return this;
        }

        /** 授权与 API 源组件（设置存储 + API 客户端 + 源管理器）；为空时不挂载 /api/v1/license/*。 */
        public Builder license(LicenseComponents license) {
            this.license = license;
            return this;
        }

        public Builder cache(DnsCache cache) {
            this.cache = cache;
            return this;
        }

        public Builder connectionTracker(ConnectionsTracker connectionTracker) {
            this.connectionTracker = connectionTracker;
            return this;
        }

        public Builder executor(Executor executor) {
            this.executor = executor;
            return this;
        }

        /**
         * 规则变更后的引擎重建钩子：装配方用 RuleService 的最新规则重建 FilterEngine 并原子替换引用。
         */
        public Builder engineRebuilder(Consumer<RuleService> engineRebuilder) {
            this.engineRebuilder = engineRebuilder;
            return this;
        }

        /** 系统设置页“重启服务”动作；为空时 API 返回 503。 */
        public Builder restartHandler(Runnable restartHandler) {
            this.restartHandler = restartHandler;
            return this;
        }

        /** 系统设置页“关闭服务”动作；为空时 API 返回 503。 */
        public Builder shutdownHandler(Runnable shutdownHandler) {
            this.shutdownHandler = shutdownHandler;
            return this;
        }

        /** 上游设置页“重置上游状态”动作；为空时 POST /api/upstream/reset 返回 503。 */
        public Builder upstreamStateResetter(UpstreamStateResetter upstreamStateResetter) {
            this.upstreamStateResetter = upstreamStateResetter;
            return this;
        }

        public WebAdminServer build() {
            if (auth == null && configManager != null) {
                auth = new AuthService(
                        configManager.current().web().adminUsername(),
                        configManager.current().web().adminPassword());
            }
            if (ruleService == null) {
                try {
                    ruleService = new RuleService(java.nio.file.Path.of("data", "filters", "user-rules.tsv"));
                } catch (IOException e) {
                    throw new IllegalStateException("初始化规则服务失败", e);
                }
            }
            if (engineRebuilder != null) {
                ruleService.onChange(() -> engineRebuilder.accept(ruleService));
            }
            return new WebAdminServer(this);
        }
    }
}