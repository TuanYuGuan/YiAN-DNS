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
 * <p><b>鉴权：</b>不走 Bearer 会话，直接复用 Web 管理员凭据
 * （{@code web.adminUsername} / {@code web.adminPassword}）做 HTTP Basic 校验，
 * 常量时间比较；失败返回 401 并携带 {@code WWW-Authenticate: Basic realm="YiANDNS"}。
 * 凭据在任何失败路径下都不会写入日志。每次请求读取当前配置，配置热更新后即时生效。</p>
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
    /** 安全事件审计过滤器（可为 null）：Basic 鉴权失败经此写入 LOGIN_FAILED + 防刷计数。 */
    private final SecurityAuditFilter securityAudit;

    /**
     * @param zoneManager   本地 Zone 管理器；null 表示功能未启用，接口返回 503
     * @param configManager 配置管理器（动态读取 Web 管理员凭据）
     * @param writeLock     与 {@link ZoneController} 共享的 Zone 写锁
     */
    public DdnsController(ZoneManager zoneManager, DnsConfigManager configManager,
                          ReentrantLock writeLock) {
        this(zoneManager, configManager, writeLock, null, null);
    }

    /**
     * 带审计注入的完整构造器。
     *
     * @param zoneManager   本地 Zone 管理器；null 表示功能未启用，接口返回 503
     * @param configManager 配置管理器（动态读取 Web 管理员凭据）
     * @param writeLock     与 {@link ZoneController} 共享的 Zone 写锁
     * @param auditLog      审计 VIP 通道；null 时跳过 DDNS_UPDATE 审计（未启用持久化）
     * @param securityAudit 安全事件审计过滤器；null 时 Basic 401 不写 LOGIN_FAILED/防刷
     */
    public DdnsController(ZoneManager zoneManager, DnsConfigManager configManager,
                          ReentrantLock writeLock, AuditLogService auditLog,
                          SecurityAuditFilter securityAudit) {
        this.zoneManager = zoneManager;
        this.configManager = Objects.requireNonNull(configManager, "configManager");
        this.writeLock = Objects.requireNonNull(writeLock, "writeLock");
        this.auditLog = auditLog;
        this.securityAudit = securityAudit;
    }

    /** 注册路由（Basic 鉴权在本 Controller 内处理，不走 HttpRouter 的 Bearer 会话）。 */
    public void register(HttpRouter router) {
        router.anonymous("GET", "/api/v1/ddns/update", this::update);
    }

    private void update(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        if (!checkBasicAuth(exchange)) {
            return;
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
        auditSuccess(exchange, domain, ipText, view, target.origin());
        HttpRouter.respondJson(exchange, 200, Map.of(
                "status", "success",
                "domain", domain,
                "ip", ipText,
                "view", view,
                "zone", target.origin()));
    }

    /**
     * 记录 DDNS_UPDATE 审计（非阻塞 offer，绝不拖慢响应）：
     * {@code user=管理员账号, clientIp=请求来源, action=DDNS_UPDATE,
     * target=域名, detail="Domain: xxx, IP: x.x.x.x, View: default, Zone: xxx"}。
     * 凭据与密码绝不写入任何字段。
     */
    private void auditSuccess(HttpExchange exchange, String domain,
                              String ipText, String view, String zoneOrigin) {
        if (auditLog == null) {
            return;
        }
        String username = configManager.current().web().adminUsername();
        String clientIp = SecurityAuditFilter.clientIpOf(exchange);
        auditLog.record(username, clientIp, "DDNS_UPDATE", domain,
                "Domain: " + domain + ", IP: " + ipText + ", View: " + view
                        + ", Zone: " + zoneOrigin);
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
     * 解析目标 IP：显式 {@code ip} 参数优先；缺省时取 {@code X-Forwarded-For}
     * 首段，再取 TCP 远端地址。只接受 IP 字面量，绝不触发 DNS 解析。
     *
     * @return 解析结果；无法确定合法 IP 时为 null
     */
    private static IpAddress resolveIp(HttpExchange exchange, String explicit) {
        if (explicit != null && !explicit.isBlank()) {
            return IpAddress.parseLiteral(explicit);
        }
        String forwarded = exchange.getRequestHeaders().getFirst("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            IpAddress parsed = IpAddress.parseLiteral(forwarded.split(",")[0].trim());
            if (parsed != null) {
                return parsed;
            }
        }
        InetSocketAddress remote = exchange.getRemoteAddress();
        return remote == null || remote.getAddress() == null
                ? null
                : IpAddress.parseLiteral(remote.getAddress().getHostAddress());
    }

    /**
     * 校验 {@code Authorization: Basic} 头（复用 Web 管理员凭据）。
     * 失败时写 401 + {@code WWW-Authenticate: Basic realm="YiANDNS"} 并返回 false。
     * 任何失败路径都不记录凭据内容（防密码泄露到日志）。
     */
    private boolean checkBasicAuth(HttpExchange exchange) throws IOException {
        String[] credentials = parseBasicCredentials(
                exchange.getRequestHeaders().getFirst("Authorization"));
        if (credentials != null) {
            var web = configManager.current().web();
            if (constantTimeEquals(web.adminUsername(), credentials[0])
                    && verifyAdminPassword(web.adminPassword(), credentials[1])) {
                return true;
            }
        }
        if (securityAudit != null) {
            // 等保审计：Basic 401 写入 LOGIN_FAILED（只记尝试的用户名，绝不记密码），
            // 并累计同 IP 失败次数——DDNS 端点是暴力破解的经典目标
            securityAudit.onLoginFailed(exchange,
                    credentials == null ? null : credentials[0],
                    "Basic 鉴权失败（凭据缺失或密码错误）");
        }
        exchange.getResponseHeaders().add("WWW-Authenticate", "Basic realm=\"YiANDNS\"");
        HttpRouter.respondJson(exchange, 401, ApiError.of("UNAUTHORIZED", "Basic 鉴权失败"));
        return false;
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