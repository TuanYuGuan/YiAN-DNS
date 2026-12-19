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

package com.example.dns.web.controller;

import com.example.dns.config.DnsConfigManager;
import com.example.dns.storage.AuditLogService;
import com.example.dns.web.auth.ApiTokenVerifier;
import com.example.dns.web.auth.Permission;
import com.example.dns.web.auth.PermissionService;
import com.example.dns.web.auth.Resource;
import com.example.dns.web.auth.Role;
import com.example.dns.web.auth.SecurityAuditFilter;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.ServiceBusyException;
import com.example.dns.web.zone.ZoneFileEditor;
import com.example.dns.zone.IpAddress;
import com.example.dns.zone.ViewDirectoryName;
import com.example.dns.zone.ZoneManager;
import com.sun.net.httpserver.HttpExchange;
import org.xbill.DNS.Name;
import org.xbill.DNS.TextParseException;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Stream;

/**
 * DDNS 动态域名更新接口（HTTP 简化版 RFC 2136）。
 *
 * <p>端点：{@code GET /api/v1/ddns/update?domain=home.example.com[&ip=...][&view=default]}。</p>
 *
 * <p><b>鉴权（Bearer 优先，Basic 过渡共存）：</b>
 * {@code Authorization: Bearer <API_TOKEN>} 走 {@link ApiTokenVerifier}（sys_tokens
 * SHA-256 哈希检索，撤销/过期/用户禁用即失效）——校验通过后按 {@link Resource#ZONE}
 * 资源面做细粒度 RBAC（有效权限须 ≥ {@link Permission#WRITE}，不足返回 403
 * {@code PERMISSION_DENIED}）。Token 无效/已吊销/用户被禁用一律 401
 * {@code UNAUTHORIZED} 同一文案，绝不区分具体原因（防吊销状态探测 oracle）。
 * 未携带 Bearer 头而携带 Basic 时走旧管理员凭据通道——<b>有意保留一个过渡版本周期</b>：
 * DDNS 中断是静默故障（客户端只写本地日志），各部署点 jar 版本与 Token 配置进度
 * 不受本端统一控制，一刀切会使未迁移环境整体失效；Basic 失败路径仍走
 * LOGIN_FAILED 审计与防刷计数。待全部客户端迁移完成后，下个版本将 Basic 统一
 * 改为 401 + 升级提示下线。401 响应携带
 * {@code WWW-Authenticate: Basic realm="YiANDNS"}（兼容存量客户端重试语义）。
 * 凭据（密码与 Token 明文）在任何失败路径下都不会写入日志或响应体。
 * 每次请求读取当前配置，配置热更新后即时生效。</p>
 *
 * <p><b>强制改密（409）不适用于本端点（有意设计）：</b>API Token 与口令生命周期解耦
 * （Token 在改密后仍然有效），DDNS 是无人值守机器面，409 闸门会让无浏览器客户端
 * 永久死锁；「待改密」风险由管理面登录管线与审计（记录用户名/tokenName）兜底。</p>
 *
 * <p><b>防篡改：</b>只允许把 Zone 文件中<b>已存在</b>的 A/AAAA 记录替换为新地址，
 * 绝不新建记录、绝不改写其他类型（CNAME 冲突同样拒绝）。因此即使凭据泄露，
 * 攻击者也只能改写管理员已明确定义的地址记录，不能注入新域名。</p>
 *
 * <p><b>IP 来源：</b>显式 {@code ip} 参数优先（仅接受 IP 字面量，
 * {@link IpAddress#parseLiteral} 保证不会触发 DNS 解析）；缺省时依次取
 * {@code X-Forwarded-For} 首段与 TCP 远端地址。</p>
 *
 * <p><b>原子写与热更新：</b>复用 {@link ZoneFileEditor#updateAddressRecord}
 * （同目录 tmp + ATOMIC_MOVE），写锁与 {@link ZoneController} 共享同一把
 * {@link ReentrantLock}，写成功后触发 {@link ZoneManager#reload()} 重建内存快照。</p>
 *
 * <p><b>跨域边界：</b>本接口只挂载在 Web 管理面端口，与 DNS 数据面完全隔离；
 * 鉴权完全由 Authorization 头决定，不依赖 Cookie/会话，浏览器脚本无法隐式附带凭据。</p>
 */
public final class DdnsController {

    private static final String ZONE_SUFFIX = ".zone";
    /** Zone 写锁超时秒数：持锁线程磁盘 I/O 卡死时快速失败降级，防管理面假死。 */
    private static final long WRITE_LOCK_TIMEOUT_SECONDS = 3;

    private final ZoneManager zoneManager;
    private final DnsConfigManager configManager;
    private final ReentrantLock writeLock;
    /** 审计 VIP 通道（可为 null：未启用 SQLite 持久化时跳过审计）。 */
    private final AuditLogService auditLog;
    /** 安全事件审计过滤器（可为 null）：鉴权失败经此写入 LOGIN_FAILED + 防刷计数。 */
    private final SecurityAuditFilter securityAudit;
    /** API Token 校验端口（可为 null：多用户体系未启用时 Bearer 通道一律 401，绝不旁路）。 */
    private final ApiTokenVerifier tokenVerifier;
    /** 细粒度权限服务（可为 null：null 时 Bearer 通路 fail-closed 403，默认拒绝）。 */
    private final PermissionService permissionService;

    /**
     * @param zoneManager   本地 Zone 管理器；null 表示功能未启用，接口返回 503
     * @param configManager 配置管理器（动态读取 Web 管理员凭据）
     * @param writeLock     与 {@link ZoneController} 共享的 Zone 写锁
     */
    public DdnsController(ZoneManager zoneManager, DnsConfigManager configManager,
                          ReentrantLock writeLock) {
        this(zoneManager, configManager, writeLock, null, null, null, null);
    }

    /**
     * 带审计注入的兼容构造器（无 Bearer 通道：多用户体系不可用场景）。
     *
     * @param zoneManager   本地 Zone 管理器；null 表示功能未启用，接口返回 503
     * @param configManager 配置管理器（动态读取 Web 管理员凭据）
     * @param writeLock     与 {@link ZoneController} 共享的 Zone 写锁
     * @param auditLog      审计 VIP 通道；null 时跳过 DDNS_UPDATE 审计（未启用持久化）
     * @param securityAudit 安全事件审计过滤器；null 时鉴权 401 不写 LOGIN_FAILED/防刷
     */
    public DdnsController(ZoneManager zoneManager, DnsConfigManager configManager,
                          ReentrantLock writeLock, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit) {
        this(zoneManager, configManager, writeLock, auditLog, securityAudit, null, null);
    }

    /**
     * 完整构造器（Bearer + RBAC + 审计全通道）。
     *
     * @param zoneManager      本地 Zone 管理器；null 表示功能未启用，接口返回 503
     * @param configManager    配置管理器（动态读取 Web 管理员凭据，Basic 过渡通道用）
     * @param writeLock        与 {@link ZoneController} 共享的 Zone 写锁
     * @param auditLog         审计 VIP 通道；null 时跳过 DDNS_UPDATE 审计（未启用持久化）
     * @param securityAudit    安全事件审计过滤器；null 时鉴权 401 不写 LOGIN_FAILED/防刷
     * @param tokenVerifier    API Token 校验端口（{@code UserService} 实现）；
     *                         null 时携带 Bearer 头的请求一律 401
     * @param permissionService 细粒度权限服务（ZONE 资源面 WRITE 判定）；
     *                         null 时 Bearer 通路 fail-closed 403
     */
    public DdnsController(ZoneManager zoneManager, DnsConfigManager configManager,
                          ReentrantLock writeLock, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit,
                          ApiTokenVerifier tokenVerifier,
                          PermissionService permissionService) {
        this.zoneManager = zoneManager;
        this.configManager = Objects.requireNonNull(configManager, "configManager");
        this.writeLock = Objects.requireNonNull(writeLock, "writeLock");
        this.auditLog = auditLog;
        this.securityAudit = securityAudit;
        this.tokenVerifier = tokenVerifier;
        this.permissionService = permissionService;
    }

    /** 注册路由（Bearer/Basic 双通道鉴权在本 Controller 内完成，不走 HttpRouter 会话与拦截器）。 */
    public void register(HttpRouter router) {
        router.anonymous("GET", "/api/v1/ddns/update", this::update);
    }

    private void update(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        Principal principal = authenticate(exchange);
        if (principal == null) {
            return; // 401/403 响应已写出
        }
        String domain;
        try {
            domain = ZoneFileEditor.normalizeZoneName(query.get("domain"));
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_DOMAIN", e.getMessage());
            return;
        }
        IpAddress ip = resolveIp(exchange, query.get("ip"));
        if (ip == null) {
            respondError(exchange, 400, "INVALID_IP",
                    "ip 参数不是合法 IP 字面量，且无法从请求（X-Forwarded-For / 远端地址）获取");
            return;
        }
        String view;
        try {
            view = normalizeView(query.get("view"));
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_VIEW", e.getMessage());
            return;
        }
        ZoneTarget target = locateZone(view, domain);
        if (target == null) {
            respondError(exchange, 404, "DOMAIN_NOT_FOUND",
                    "视图 " + view + " 下没有覆盖该域名的 Zone: " + domain);
            return;
        }
        InetAddress address;
        try {
            address = InetAddress.getByAddress(ip.bytes());
        } catch (UnknownHostException e) {
            respondError(exchange, 400, "INVALID_IP", "IP 地址无法转换");
            return;
        }
        String ipText = address.getHostAddress();
        try {
            Name origin = Name.fromString(target.origin() + ".");
            Name owner = Name.fromString(domain + ".");
            // 写锁带超时获取：与 ZoneController.withWriteLock 同款防死锁降级，
            // 持锁线程因磁盘 I/O 卡死时 DDNS 快速失败 503，绝不无限期排队。
            boolean acquired;
            try {
                acquired = writeLock.tryLock(WRITE_LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new ServiceBusyException("系统正忙，请稍后重试");
            }
            if (!acquired) {
                throw new ServiceBusyException("系统正忙，请稍后重试");
            }
            try {
                ZoneFileEditor.updateAddressRecord(target.file(), origin, owner, address);
                zoneManager.reload();
            } finally {
                writeLock.unlock();
            }
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
            return;
        } catch (NoSuchElementException e) {
            respondError(exchange, 403, "RECORD_NOT_PERMITTED",
                    "只允许更新已存在的 A/AAAA 记录: " + e.getMessage());
            return;
        } catch (TextParseException e) {
            respondError(exchange, 400, "INVALID_DOMAIN", "域名解析失败: " + e.getMessage());
            return;
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_RECORD_UPDATE", e.getMessage());
            return;
        } catch (NoSuchFileException e) {
            // 404 脱敏：NoSuchFileException.getMessage() 就是服务器绝对路径，绝不回显
            respondError(exchange, 404, "ZONE_NOT_FOUND", "Zone 文件不存在");
            return;
        } catch (IOException e) {
            respondError(exchange, 500, "DDNS_UPDATE_FAILED", "更新 Zone 记录失败("
                    + e.getClass().getSimpleName() + ")");
            return;
        }
        // 等保审计：DDNS 修改成功必须留痕（此前动态解析被篡改后 audit_logs 无任何记录，
        // 攻击者可无痕改写 A/AAAA——现在写 DDNS_UPDATE 到审计 VIP 通道，异步落库）
        auditSuccess(exchange, principal, domain, ipText, view, target.origin());
        HttpRouter.respondJson(exchange, 200, Map.of(
                "status", "success",
                "domain", domain,
                "ip", ipText,
                "view", view,
                "zone", target.origin()));
    }

    /**
     * 记录 DDNS_UPDATE 审计（非阻塞 offer，绝不拖慢响应）：
     * {@code user=鉴权主体（Bearer→Token 所属用户名；Basic→Web 管理员用户名）,
     * clientIp=请求来源, action=DDNS_UPDATE, target=域名,
     * detail="Domain: xxx, IP: x.x.x.x, View: default, Zone: xxx, Auth: Bearer, Token: 名称"}。
     * 凭据（密码与 Token 明文）绝不写入任何字段；tokenName 为管理员自设标签，非敏感。
     */
    private void auditSuccess(HttpExchange exchange, Principal principal, String domain,
                              String ipText, String view, String zoneOrigin) {
        if (auditLog == null) {
            return;
        }
        String clientIp = auditClientIp(exchange);
        String authTag = principal.bearer()
                ? ", Auth: Bearer, Token: " + principal.tokenName()
                : ", Auth: Basic(过渡)";
        auditLog.record(principal.username(), clientIp, "DDNS_UPDATE", domain,
                "Domain: " + domain + ", IP: " + ipText + ", View: " + view
                        + ", Zone: " + zoneOrigin + authTag);
    }

    /**
     * 在指定视图目录中查找覆盖 domain 的 Zone 文件（文件名即 origin，与
     * {@link ZoneController} 的 {@code zoneFile(view, zoneName)} 同一目录模型）。
     * 存在嵌套 Zone（如 example.com 与 sub.example.com）时取最长 origin（最具体）。
     *
     * @return 命中的 Zone；没有覆盖该域名的 Zone 时为 null
     */
    private ZoneTarget locateZone(String view, String domain) {
        Path directory = zonesRoot().resolve(view).normalize();
        if (!directory.startsWith(zonesRoot())) {
            return null;
        }
        if (!Files.isDirectory(directory)) {
            // 视图目录尚未创建（如刚规划的 v4_/v6_ 网段）：视同该视图下没有 Zone，
            // 走统一的 404 DOMAIN_NOT_FOUND，而不是 500
            return null;
        }
        try (Stream<Path> stream = Files.list(directory)) {
            ZoneTarget best = null;
            for (Path path : stream.toList()) {
                String fileName = path.getFileName().toString().toLowerCase(Locale.ROOT);
                if (!Files.isRegularFile(path) || !fileName.endsWith(ZONE_SUFFIX)) {
                    continue;
                }
                String origin = fileName.substring(0, fileName.length() - ZONE_SUFFIX.length());
                boolean covers = domain.equals(origin) || domain.endsWith("." + origin);
                if (covers && (best == null || origin.length() > best.origin().length())) {
                    best = new ZoneTarget(origin, path);
                }
            }
            return best;
        } catch (IOException e) {
            throw new UncheckedIOException("扫描 Zone 目录失败", e);
        }
    }

    /**
     * 解析目标 IP：显式 {@code ip} 参数优先；缺省时——
     * <ul>
     *   <li><b>合规开启（H5）</b>：与管理面统一，经可信代理判定后逐跳剥离
     *       {@code X-Forwarded-For}（不可信来源的 XFF 一律忽略，回退远端地址）；</li>
     *   <li><b>合规关闭</b>：保持历史行为——无条件取 XFF 首段，再回退 TCP 远端地址。</li>
     * </ul>
     * 只接受 IP 字面量，绝不触发 DNS 解析。
     *
     * @return 解析结果；无法确定合法 IP 时为 null
     */
    private IpAddress resolveIp(HttpExchange exchange, String explicit) {
        if (explicit != null && !explicit.isBlank()) {
            return IpAddress.parseLiteral(explicit);
        }
        if (configManager.current().compliance().level2Enabled()) {
            // H5（合规开）：可信才采信（红线6），与管理面 clientIp 同一解析核心
            String resolved = securityAudit != null
                    ? securityAudit.clientIp(exchange)
                    : remoteLiteralHost(exchange);
            IpAddress parsed = IpAddress.parseLiteral(resolved);
            return parsed != null ? parsed : remoteLiteral(exchange);
        }
        // 合规关：历史行为逐字节保留（红线2）——无条件 XFF 首段
        String forwarded = exchange.getRequestHeaders().getFirst("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            IpAddress parsed = IpAddress.parseLiteral(forwarded.split(",")[0].trim());
            if (parsed != null) {
                return parsed;
            }
        }
        return remoteLiteral(exchange);
    }

    /** 远端地址字面量（XFF 不可用时的回退；null=无法确定）。 */
    private static IpAddress remoteLiteral(HttpExchange exchange) {
        InetSocketAddress remote = exchange.getRemoteAddress();
        return remote == null || remote.getAddress() == null
                ? null : IpAddress.parseLiteral(remote.getAddress().getHostAddress());
    }

    /** 远端地址字符串（空串=无法确定）。 */
    private static String remoteLiteralHost(HttpExchange exchange) {
        InetSocketAddress remote = exchange.getRemoteAddress();
        return remote == null || remote.getAddress() == null
                ? "" : remote.getAddress().getHostAddress();
    }

    /**
     * H5：DDNS 审计来源 IP——合规开启时经可信代理解析 XFF 真实客户端；
     * 合规关闭时直接取远端地址（历史行为，审计列不解析 XFF）。
     */
    private String auditClientIp(HttpExchange exchange) {
        if (configManager.current().compliance().level2Enabled() && securityAudit != null) {
            return securityAudit.clientIp(exchange);
        }
        return SecurityAuditFilter.clientIpOf(exchange);
    }

    /** 鉴权成功主体：审计 user 字段与 details 后缀的来源。 */
    private record Principal(String username, boolean bearer, String tokenName) {
    }

    /**
     * 鉴权入口：<b>Bearer 优先</b>（API Token + ZONE 面 WRITE RBAC）；未携带 Bearer
     * 时回落 Basic 过渡通道（下个大版本移除）。失败时对应 401/403 响应已写出，返回 null。
     */
    private Principal authenticate(HttpExchange exchange) throws IOException {
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        if (header != null && header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return authenticateBearer(exchange, header.substring(7).trim());
        }
        return checkBasicAuth(exchange);
    }

    /**
     * 校验 {@code Authorization: Bearer} API Token（{@link ApiTokenVerifier}，即
     * {@code UserService.verify}：sys_tokens 按 SHA-256 哈希检索，usable 校验
     * ACTIVE 状态 + 有效期 + 所属用户存在且 ACTIVE）。
     * <p><b>统一 401：</b>Token 缺失上下文无法区分无效/已吊销/已过期/用户禁用——
     * 一律走与 Basic 失败同文案的 401（{@link #unauthorized}），避免向匿名探测者
     * 泄露「该 Token 曾有效但被吊销」这类状态 oracle。</p>
     * <p><b>RBAC：</b>校验通过后按 {@link Resource#ZONE} 资源面取有效权限
     * （用户覆盖 &gt; 角色默认，截断到角色上限），须满足 {@link Permission#WRITE}；
     * 不足 → 403 {@code PERMISSION_DENIED}（FORBIDDEN_ACCESS 越权审计由
     * {@code SecurityAuditFilter.afterHandler} 对 403 响应码自动补记）。
     * permissionService 为 null 属装配残缺，fail-closed 直接 403。</p>
     * <p>Token 原文在任何路径都不写入响应/审计/防刷记录（onLoginFailed 的 username
     * 传 null）。409 强制改密闸门有意不适用：Token 生命周期与口令解耦，
     * 无人值守机器面被 409 挡住即永久死锁（见类注释）。</p>
     */
    private Principal authenticateBearer(HttpExchange exchange, String rawToken) throws IOException {
        ApiTokenVerifier.Resolved resolved =
                tokenVerifier == null ? null : tokenVerifier.verify(rawToken);
        if (resolved == null) {
            if (securityAudit != null) {
                // Bearer 失败用户名未知（库内只存哈希），审计记匿名尝试；Token 原文绝不入审计
                securityAudit.onLoginFailed(exchange, null,
                        "API Token 鉴权失败（无效/已吊销/已过期或用户被禁用）");
            }
            unauthorized(exchange);
            return null;
        }
        Permission effective = permissionService == null
                ? Permission.NONE
                : permissionService.effective(resolved.username(),
                        Role.parse(resolved.role()), Resource.ZONE);
        if (!effective.satisfies(Permission.WRITE)) {
            HttpRouter.respondJson(exchange, 403, ApiError.of("PERMISSION_DENIED",
                    "当前用户无权更新该域名（" + Resource.ZONE.label()
                            + " 需要" + Permission.WRITE.label() + "权限）"));
            return null;
        }
        return new Principal(resolved.username(), true, resolved.tokenName());
    }

    /**
     * 统一 401（Basic 与 Bearer 失败共用同一文案与状态语义）：携带
     * {@code WWW-Authenticate: Basic} 挑战保留存量 Basic 客户端的重试兼容；
     * 绝不区分失败具体原因，绝不回显凭据内容。
     */
    private void unauthorized(HttpExchange exchange) throws IOException {
        exchange.getResponseHeaders().add("WWW-Authenticate", "Basic realm=\"YiANDNS\"");
        HttpRouter.respondJson(exchange, 401,
                ApiError.of("UNAUTHORIZED", "鉴权失败（凭据无效或已吊销）"));
    }

    /**
     * 校验 {@code Authorization: Basic} 头（复用 Web 管理员凭据）——<b>过渡通道</b>：
     * 为存量 Basic 客户端保留一个版本周期，新部署一律用 API Token；下个大版本本方法
     * 入口将改为直接 401 + 升级提示。成功返回以管理员用户名为主体的 Principal。
     * <p><b>B7（等保合规红线）：</b>{@code compliance.level2Enabled=true} 时本通道
     * <b>整体禁用</b>——在解析凭据之前直接 401，不进入 {@code verifyAdminPassword}，
     * 不给弱口令爆破面（Basic 天然绕过 LoginRateLimiter/强制改密/PasswordPolicy 三道
     * 闸门）；Bearer API Token 机器面完全保留。合规关闭时逐字节历史行为。</p>
     * 失败时写统一 401。任何失败路径都不记录凭据内容（防密码泄露到日志）。
     */
    private Principal checkBasicAuth(HttpExchange exchange) throws IOException {
        // B7：合规开启即禁用 Basic 过渡通道（口令在判定前就被拒，爆破无入口）
        if (configManager.current().compliance().level2Enabled()) {
            if (auditLog != null) {
                auditLog.record("anonymous", remoteAddress(exchange),
                        "DDNS_BASIC_DISABLED", "/api/v1/ddns/update",
                        "compliance on: Basic channel disabled, use Bearer API Token");
            }
            HttpRouter.respondJson(exchange, 401, ApiError.of("UNAUTHORIZED",
                    "等保合规已禁用 Basic 过渡通道，请改用 API Token（Bearer）进行 DDNS 更新"));
            return null;
        }
        String[] credentials = parseBasicCredentials(
                exchange.getRequestHeaders().getFirst("Authorization"));
        if (credentials != null) {
            var web = configManager.current().web();
            if (constantTimeEquals(web.adminUsername(), credentials[0])
                    && verifyAdminPassword(web.adminPassword(), credentials[1])) {
                return new Principal(web.adminUsername(), false, null);
            }
        }
        if (securityAudit != null) {
            // 等保审计：401 写入 LOGIN_FAILED（只记尝试的用户名，绝不记密码），
            // 并累计同 IP 失败次数——DDNS 端点是暴力破解的经典目标
            securityAudit.onLoginFailed(exchange,
                    credentials == null ? null : credentials[0],
                    "Basic 鉴权失败（凭据缺失或密码错误）");
        }
        unauthorized(exchange);
        return null;
    }

    /** 审计用来源地址（DDNS_BASIC_DISABLED 记录来源 IP）：合规开经可信代理解析 XFF（H5）。 */
    private String remoteAddress(HttpExchange exchange) {
        return auditClientIp(exchange);
    }

    /**
     * 校验配置中的管理员密码：迁移后为 {@code pbkdf2$} 哈希走常数时间 PBKDF2 比对，
     * 迁移前（旧明文配置）兼容常数时间明文比对。任何路径都不记录凭据内容。
     */
    private static boolean verifyAdminPassword(String configured, String provided) {
        if (configured == null || provided == null) {
            return false;
        }
        return com.example.dns.config.PasswordHasher.isHash(configured)
                ? com.example.dns.config.PasswordHasher.matches(provided, configured)
                : constantTimeEquals(configured, provided);
    }

    /** 解析 Basic 凭据（{@code 用户名:密码}，密码可含冒号）；格式非法返回 null。 */
    private static String[] parseBasicCredentials(String header) {
        if (header == null || !header.regionMatches(true, 0, "Basic ", 0, 6)) {
            return null;
        }
        try {
            String decoded = new String(Base64.getDecoder().decode(header.substring(6).trim()),
                    StandardCharsets.UTF_8);
            int separator = decoded.indexOf(':');
            if (separator < 0) {
                return null;
            }
            return new String[] {decoded.substring(0, separator), decoded.substring(separator + 1)};
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** 常量时间字符串比较（防时序侧信道）。 */
    private static boolean constantTimeEquals(String expected, String actual) {
        if (expected == null || actual == null) {
            return false;
        }
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8));
    }

    /** 视图参数校验：缺省或显式 default 均放行（回归修复：显式传 view=default 曾被误判非法）；
     * 其余显式值必须是合法 v4_/v6_ 网段目录，物理视图 ID 强约束不变。 */
    private static String normalizeView(String raw) {
        String view = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (view.isEmpty() || ViewDirectoryName.DEFAULT.equals(view)) {
            return ViewDirectoryName.DEFAULT;
        }
        if (ViewDirectoryName.parse(view) == null) {
            throw new IllegalArgumentException(
                    "视图目录必须为 default 或 v4_<cidr> / v6_<cidr>");
        }
        return view;
    }

    private Path zonesRoot() {
        return zoneManager.zonesDirectory().toAbsolutePath().normalize();
    }

    private boolean ensureEnabled(HttpExchange exchange) throws IOException {
        if (zoneManager != null) {
            return true;
        }
        respondError(exchange, 503, "ZONE_DISABLED", "本地 Zone 功能未启用");
        return false;
    }

    private static void respondError(HttpExchange exchange, int status,
                                     String code, String message) throws IOException {
        HttpRouter.respondJson(exchange, status, ApiError.of(code, message));
    }

    /** 命中的 Zone 目标：文件名即 origin（小写无尾点）。 */
    private record ZoneTarget(String origin, Path file) {
    }
}