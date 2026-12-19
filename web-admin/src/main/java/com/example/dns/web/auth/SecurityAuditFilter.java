/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web.auth;

import com.example.dns.storage.AuditLogService;
import com.sun.net.httpserver.HttpExchange;

import java.util.ArrayDeque;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.nio.charset.StandardCharsets;

/**
 * 安全事件审计过滤器：把管理面的关键安全事件写入审计 VIP 通道（等保 2.0
 * 「安全审计」红线——暴力破解、越权探测必须留痕）。
 *
 * <p>捕获三类事件：</p>
 * <ul>
 *   <li><b>LOGIN_FAILED</b>：登录/鉴权失败（密码错误 401、Bearer 令牌缺失或失效 401），
 *       记录尝试的用户名与客户端 IP，绝不记录密码；</li>
 *   <li><b>FORBIDDEN_ACCESS</b>：携带有效凭据却被业务拒绝（403，如 DDNS 防篡改
 *       {@code RECORD_NOT_PERMITTED}）——典型的越权探测行为；</li>
 *   <li><b>BRUTE_FORCE_DETECTED</b>：同一客户端 IP 在 60 秒窗口内登录失败
 *       超过 {@value #BRUTE_FORCE_THRESHOLD} 次即触发一次告警记录，
 *       详情中给出「建议触发 IP 封禁」的处置建议。</li>
 * </ul>
 *
 * <p><b>性能契约：</b>所有方法都只做 {@link AuditLogService#record} 的 O(1) 非阻塞
 * offer + 内存滑动窗口计数，绝不在 API 主线程做任何 IO/同步落盘——鉴权热路径
 * 不因审计引入延迟。</p>
 *
 * <p><b>防内存膨胀：</b>失败窗口按 IP 分桶存于 {@link ConcurrentHashMap}，超过
 * {@value #MAX_TRACKED_IPS} 个 IP 时整体清空（DDoS 式扫描场景下宁可重置计数，
 * 不允许映射表无限增长）。</p>
 */
public final class SecurityAuditFilter {

    /** 审计动作：登录/鉴权失败。 */
    public static final String ACTION_LOGIN_FAILED = "LOGIN_FAILED";
    /** 审计动作：越权探测（有效凭据访问被 403 拒绝）。 */
    public static final String ACTION_FORBIDDEN_ACCESS = "FORBIDDEN_ACCESS";
    /** 审计动作：暴力破解告警（建议 IP 封禁）。 */
    public static final String ACTION_BRUTE_FORCE_DETECTED = "BRUTE_FORCE_DETECTED";
    /** 审计动作：暴力破解已被频控拦截（429，由 {@link LoginRateLimiter} 触发）。 */
    public static final String ACTION_BRUTE_FORCE_BLOCKED = "BRUTE_FORCE_BLOCKED";
    /** 审计动作：改密失败（旧密码错误 / 口令策略拒绝；H7，仅合规开启时记录）。 */
    public static final String ACTION_PASSWORD_CHANGE_FAILED = "PASSWORD_CHANGE_FAILED";
    /** 审计动作：安全策略拒绝（用户管理策略 / 高危清空参数非法；H7，仅合规开启时记录）。 */
    public static final String ACTION_POLICY_REJECTED = "POLICY_REJECTED";
    /** 审计动作：TLS 访问策略拒绝（HTTPS_REQUIRED 400 / LISTENER_NOT_SECURE 403；H7）。 */
    public static final String ACTION_TLS_POLICY_REJECTED = "HTTPS_REQUIRED_REJECTED";

    /** 触发暴力破解告警的失败次数阈值（同一 IP，60 秒窗口内）。 */
    public static final int BRUTE_FORCE_THRESHOLD = 5;
    /** 暴力破解判定滑动窗口（毫秒）。 */
    public static final long BRUTE_FORCE_WINDOW_MS = 60_000L;
    /** 最多跟踪的失败 IP 数（防内存膨胀的硬上限）。 */
    private static final int MAX_TRACKED_IPS = 10_000;

    /** 审计 VIP 通道；为 null（未启用 SQLite 持久化）时全部方法退化为无操作。 */
    private final AuditLogService auditLog;
    /** Bearer 会话校验：从合法令牌反解操作者用户名。 */
    private final AuthService auth;
    /** IP → 失败滑动窗口。 */
    private final ConcurrentHashMap<String, FailureWindow> failuresByIp = new ConcurrentHashMap<>();
    /** 等保二级开关供应器（H5：仅开启时解析 XFF；null 视为关闭 → 直接 remote，历史行为）。 */
    private final java.util.function.BooleanSupplier level2;
    /** 可信反代源 CIDR 白名单供应器（复用 B2 的 web.tls.trustedProxies；null 视为空=仅回环）。 */
    private final java.util.function.Supplier<java.util.List<String>> trustedProxies;

    /**
     * @param auditLog 审计 VIP 通道；null 时过滤器退化为无操作（未启用持久化）
     * @param auth     认证服务（用于从 Bearer 令牌反解用户名）；可为 null
     */
    public SecurityAuditFilter(AuditLogService auditLog, AuthService auth) {
        this(auditLog, auth, null, null);
    }

    /**
     * 注入合规开关与可信反代白名单（生产装配使用；H5 XFF 真实客户端 IP 解析）。
     *
     * @param level2         合规开关供应器（null 视为关闭 → 不解析 XFF，历史行为）
     * @param trustedProxies 可信反代源 CIDR 白名单供应器（null 视为空 = 仅回环可信）
     */
    public SecurityAuditFilter(AuditLogService auditLog, AuthService auth,
                               java.util.function.BooleanSupplier level2,
                               java.util.function.Supplier<java.util.List<String>> trustedProxies) {
        this.auditLog = auditLog;
        this.auth = auth;
        this.level2 = level2 == null ? () -> false : level2;
        this.trustedProxies = trustedProxies == null ? java.util.List::of : trustedProxies;
    }

    /**
     * 等保二级开关当前快照（P1 全局约束）：供调用方对「新增埋点」做开关门控——
     * level2=false 时新增留痕必须静默（回归历史行为）。P0 既有埋点
     * （LOGIN_FAILED/afterHandler→FORBIDDEN_ACCESS 等）不经此门控，历史行为不变。
     *
     * @return 合规开关是否开启（未注入时恒 false）
     */
    public boolean level2Enabled() {
        return level2.getAsBoolean();
    }

    /**
     * H5：解析真实客户端 IP——仅当合规开启且 TCP 远端为可信代理（回环或命中
     * {@code web.tls.trustedProxies}）时才采信 {@code X-Forwarded-For} 并逐跳剥离；
     * 其余场景（合规关闭 / 远端不可信 / 无 XFF）一律直接返回远端地址。
     * <p><b>安全边界（红线）</b>：不可信来源的 XFF 头整体忽略——攻击者直连伪造
     * XFF 不会污染审计/限流/锁定；合规关闭时不进入解析，历史行为逐字节不变。</p>
     * <p>性能：管理面每请求一次，纯字符串操作 + 字面量校验，零 DNS、零 IO。</p>
     *
     * @param exchange 当前请求
     * @return 真实客户端 IP（远端地址字面量；无法确定时空串，由审计归一化）
     */
    public String clientIp(HttpExchange exchange) {
        java.net.InetSocketAddress remote = exchange.getRemoteAddress();
        java.net.InetAddress address = remote == null ? null : remote.getAddress();
        String remoteHost = address == null ? "" : address.getHostAddress();
        if (!level2.getAsBoolean()) {
            return remoteHost; // 合规关闭：直接 remote，不解析 XFF（历史行为）
        }
        java.util.List<String> forwarded = exchange.getRequestHeaders().get("X-Forwarded-For");
        if (forwarded == null || forwarded.isEmpty()) {
            return remoteHost;
        }
        if (!isTrustedHost(remoteHost, address, trustedProxies.get())) {
            return remoteHost; // 不可信来源的 XFF 一律忽略（红线 6）
        }
        java.util.List<String> segments = new java.util.ArrayList<>();
        for (String header : forwarded) {
            if (header == null || header.isBlank()) {
                continue;
            }
            for (String part : header.split(",")) {
                segments.add(part.trim());
            }
        }
        return resolveClientIp(remoteHost, segments, trustedProxies.get());
    }

    /**
     * H5 逐跳剥离纯函数（可独立单测）：从右往左跳过可信代理（回环或命中 CIDR 白名单），
     * 第一个不可信地址即真实客户端；段非法（非 IP 字面量）立即停止左移并退回已确认
     * 候选——宁可失真记远端也不采信垃圾段；全链可信时返回最左可信段。
     *
     * @param remoteHost   远端地址（候选初始值）
     * @param xffSegments  已按逗号拆分并 trim 的 XFF 段（按原始顺序，左→右）
     * @param trustedCidrs 可信代理 CIDR 白名单（可为 null/空 = 仅回环）
     * @return 解析后的客户端 IP
     */
    static String resolveClientIp(String remoteHost, java.util.List<String> xffSegments,
                                  java.util.List<String> trustedCidrs) {
        String candidate = remoteHost;
        for (int i = xffSegments.size() - 1; i >= 0; i--) {
            String segment = xffSegments.get(i);
            if (segment == null || segment.isEmpty()) {
                continue; // 尾逗号/空段跳过
            }
            if (com.example.dns.zone.IpAddress.parseLiteral(segment) == null) {
                return candidate; // 非法段：停止左移，不采信更左侧内容
            }
            if (isTrustedHost(segment, null, trustedCidrs)) {
                candidate = segment; // 可信代理（回环/CIDR）：跳过并推进候选
                continue;
            }
            return segment; // 第一个不可信地址 = 真实客户端
        }
        return candidate;
    }

    /**
     * 远端/段是否可信代理源：回环恒可信（与 B2 {@code HttpRouter.isTrustedProxySource}
     * 同口径）+ 命中 {@code web.tls.trustedProxies} CIDR 白名单（非法条目防御性跳过）。
     *
     * @param host    待判定地址字面量
     * @param address 远端 InetAddress（可为 null；段判定时传 null，仅用 host 字面量）
     * @param cidrs   可信代理 CIDR 白名单（可为 null/空 = 仅回环）
     */
    static boolean isTrustedHost(String host, java.net.InetAddress address,
                                 java.util.List<String> cidrs) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        if (address != null && address.isLoopbackAddress()) {
            return true;
        }
        if (host.startsWith("127.") || "::1".equals(host)
                || "0:0:0:0:0:0:0:1".equals(host)) {
            return true;
        }
        if (cidrs == null || cidrs.isEmpty()) {
            return false;
        }
        String normalized = host;
        int scope = normalized.indexOf('%');
        if (scope >= 0) {
            normalized = normalized.substring(0, scope); // IPv6 scope 后缀不参与匹配
        }
        for (String cidr : cidrs) {
            try {
                if (com.example.dns.filter.client.ClientMatcher.of(cidr).matches(normalized)) {
                    return true;
                }
            } catch (RuntimeException ignored) {
                // 配置期 ConfigValidator 已拒绝非法 CIDR；此处仅防御运行时脏数据
            }
        }
        return false;
    }

    /**
     * 鉴权失败入口（401）：登录密码错误、Basic 凭据错误、Bearer 令牌缺失/失效统一走这里。
     * 记录 LOGIN_FAILED 并累计同 IP 失败次数（超阈值触发 BRUTE_FORCE_DETECTED）。
     *
     * @param clientIp 客户端 IP
     * @param username 尝试的用户名（Basic 场景可取到；Bearer 缺失场景为 null → anonymous）
     * @param detail   失败原因描述（绝不包含密码）
     */
    public void onLoginFailed(String clientIp, String username, String detail) {
        if (auditLog == null) {
            return;
        }
        auditLog.record(username, clientIp, ACTION_LOGIN_FAILED, "auth",
                detail == null ? "" : detail);
        trackBruteForce(clientIp, username);
    }

    /**
     * {@link HttpExchange} 便捷重载：自动提取客户端 IP 后转 {@link #onLoginFailed}。
     *
     * @param exchange 当前请求
     * @param username 尝试的用户名（可为 null）
     * @param detail   失败原因
     */
    public void onLoginFailed(HttpExchange exchange, String username, String detail) {
        onLoginFailed(clientIp(exchange), username, detail);
    }

    /**
     * 越权探测入口（403）：携带有效凭据却被业务拒绝。记录动作、操作者与请求 URI。
     *
     * @param clientIp 客户端 IP
     * @param username 操作者（Bearer 会话用户名或 Basic 认证用户名；未知为 null → anonymous）
     * @param uri      被拒绝的请求 URI（含 query）
     */
    public void onForbiddenAccess(String clientIp, String username, String uri) {
        if (auditLog == null) {
            return;
        }
        auditLog.record(username, clientIp, ACTION_FORBIDDEN_ACCESS, "web",
                "URI: " + (uri == null ? "" : uri));
    }

    /**
     * 暴力破解拦截入口（429）：由 {@link LoginRateLimiter} 判定该 IP 已超限时调用。
     * 被拦截的请求不再进入登录流程（不产生 LOGIN_FAILED），本方法单独以
     * {@link #ACTION_BRUTE_FORCE_BLOCKED} 留痕——审计与拦截两条链路互补。
     *
     * @param clientIp 客户端 IP
     * @param username 尝试的用户名（请求体缺失时为 null → anonymous）
     * @param detail   拦截详情（窗口与次数描述；绝不包含密码）
     */
    public void onBruteForceBlocked(String clientIp, String username, String detail) {
        if (auditLog == null) {
            return;
        }
        auditLog.record(username, clientIp, ACTION_BRUTE_FORCE_BLOCKED, "auth",
                detail == null ? "" : detail);
    }

    /**
     * 改密失败入口（400，H7）：旧密码错误或口令策略拒绝。记录 PASSWORD_CHANGE_FAILED，
     * 并计入既有暴力破解滑动窗口——同 IP 猜旧密码与猜登录密码同属爆破攻击面。
     * <p>仅在 {@code compliance.level2Enabled=true} 时由调用方进入（合规关闭不新增审计）。</p>
     *
     * @param exchange 当前请求
     * @param username 会话用户名（操作者）
     * @param detail   失败原因（绝不包含任何密码）
     */
    public void onPasswordChangeFailed(HttpExchange exchange, String username, String detail) {
        if (auditLog == null) {
            return;
        }
        String clientIp = clientIp(exchange);
        auditLog.record(username, clientIp, ACTION_PASSWORD_CHANGE_FAILED, "auth",
                detail == null ? "" : detail);
        trackBruteForce(clientIp, username);
    }

    /**
     * 安全策略拒绝入口（400/403，H7）：用户管理口令策略拒绝、高危清空参数非法等。
     * 记录 POLICY_REJECTED，detail 携带具体错误 code（如 INVALID_USER / APPROVER_SELF）。
     * <p>仅在 {@code compliance.level2Enabled=true} 时由调用方进入。</p>
     *
     * @param exchange 当前请求
     * @param username 操作者（Bearer 会话用户名；未知为空串 → anonymous）
     * @param code     业务错误 code（ApiError.code）
     * @param detail   拒绝原因描述
     */
    public void onPolicyRejected(HttpExchange exchange, String username, String code,
                                 String detail) {
        if (auditLog == null) {
            return;
        }
        auditLog.record(username, clientIp(exchange), ACTION_POLICY_REJECTED, "web",
                (code == null ? "" : code) + (detail == null || detail.isEmpty()
                        ? "" : ": " + detail));
    }

    /**
     * TLS 访问策略拒绝入口（400/403，H7）：{@code HTTPS_REQUIRED}（明文访问已启用
     * HTTPS 的管理面）与 {@code LISTENER_NOT_SECURE}（合规开启但监听未满足安全态）。
     * 两事件同属「明文/非 TLS 访问被安全策略拒绝」，统一 action 便于审计精确捞取。
     * <p>由 {@code HttpRouter.applySecurity} 就地调用——该方法在 dispatch 之前返回 false，
     * 绕过后置 403 钩子（afterHandler），必须就地留痕。</p>
     *
     * @param exchange 当前请求
     * @param code     业务错误 code（HTTPS_REQUIRED / LISTENER_NOT_SECURE）
     * @param detail   拒绝原因描述
     */
    public void onTlsPolicyRejected(HttpExchange exchange, String code, String detail) {
        if (auditLog == null) {
            return;
        }
        auditLog.record(resolveUsername(exchange), clientIp(exchange),
                ACTION_TLS_POLICY_REJECTED, "web",
                (code == null ? "" : code) + (detail == null || detail.isEmpty()
                        ? "" : ": " + detail));
    }

    /**
     * 路由分发后置钩子：处理器返回后检查响应码，403 即记 FORBIDDEN_ACCESS。
     * 由 {@code HttpRouter.dispatch} 在处理器正常返回后调用（异常 500 路径不调用）。
     * 响应头未发出的极端场景（处理器静默返回）按忽略处理，绝不抛出影响主流程。
     *
     * @param exchange 已完成处理的请求
     */
    public void afterHandler(HttpExchange exchange) {
        try {
            if (exchange.getResponseCode() == 403) {
                onForbiddenAccess(clientIp(exchange), resolveUsername(exchange),
                        String.valueOf(exchange.getRequestURI()));
            }
        } catch (RuntimeException ignored) {
            // 审计钩子绝不反噬请求主链路
        }
    }

    /** 提取客户端 IP（远端地址不可用时返回空串，由 AuditLogRecord 归一化）。 */
    public static String clientIpOf(HttpExchange exchange) {
        var remote = exchange.getRemoteAddress();
        return remote == null || remote.getAddress() == null
                ? "" : remote.getAddress().getHostAddress();
    }

    /**
     * 从请求头反解操作者用户名：优先 Bearer 会话（真实登录用户）；
     * 回退解析 Basic 用户名——能走到 403 的 Basic 请求必然已通过常量时间
     * 凭据校验（401 在此前已返回），因此该用户名可信；绝不返回密码。
     *
     * @return 用户名；无法确定时返回空串（落库归一化为 anonymous）
     */
    private String resolveUsername(HttpExchange exchange) {
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        if (header == null) {
            return "";
        }
        if (header.startsWith("Bearer ")) {
            if (auth != null) {
                AuthService.Session session =
                        auth.validate(header.substring("Bearer ".length()).trim());
                if (session != null) {
                    return session.username();
                }
            }
            return "";
        }
        if (header.regionMatches(true, 0, "Basic ", 0, 6)) {
            try {
                String decoded = new String(Base64.getDecoder()
                        .decode(header.substring(6).trim()), StandardCharsets.UTF_8);
                int separator = decoded.indexOf(':');
                return separator < 0 ? "" : decoded.substring(0, separator);
            } catch (IllegalArgumentException e) {
                return "";
            }
        }
        return "";
    }

    /**
     * 暴力破解滑动窗口计数：同一 IP 60 秒内失败超过 {@value #BRUTE_FORCE_THRESHOLD} 次
     * （即第 6 次失败起）触发一次 BRUTE_FORCE_DETECTED 审计告警，同一窗口内不重复告警。
     */
    private void trackBruteForce(String clientIp, String username) {
        if (clientIp == null || clientIp.isBlank() || auditLog == null) {
            return;
        }
        if (failuresByIp.size() > MAX_TRACKED_IPS) {
            // 扫描风暴/伪造源 IP 场景下的内存兜底：整体重置计数，绝不 OOM
            failuresByIp.clear();
        }
        long now = System.currentTimeMillis();
        FailureWindow window = failuresByIp.computeIfAbsent(clientIp, k -> new FailureWindow());
        int count = window.record(now);
        if (count > BRUTE_FORCE_THRESHOLD && window.markAlerted(now)) {
            auditLog.record(username, clientIp, ACTION_BRUTE_FORCE_DETECTED, "auth",
                    "同一 IP " + (BRUTE_FORCE_WINDOW_MS / 1000) + " 秒内登录失败 "
                            + count + " 次（阈值 " + BRUTE_FORCE_THRESHOLD + "），建议触发 IP 封禁");
        }
    }

    /** 单 IP 的失败时间滑动窗口（方法级同步即可：鉴权失败本身是低频路径）。 */
    private static final class FailureWindow {

        private final ArrayDeque<Long> timestamps = new ArrayDeque<>();
        private long lastAlertAtMs;

        /** 记录一次失败并淘汰窗口外旧样本，返回窗口内失败次数。 */
        synchronized int record(long now) {
            timestamps.addLast(now);
            long cutoff = now - BRUTE_FORCE_WINDOW_MS;
            while (!timestamps.isEmpty() && timestamps.peekFirst() < cutoff) {
                timestamps.pollFirst();
            }
            return timestamps.size();
        }

        /**
         * 尝试占用本窗口的告警名额：同一窗口内只允许触发一次 BRUTE_FORCE_DETECTED。
         *
         * @return true 表示本次获得告警名额
         */
        synchronized boolean markAlerted(long now) {
            if (now - lastAlertAtMs >= BRUTE_FORCE_WINDOW_MS) {
                lastAlertAtMs = now;
                return true;
            }
            return false;
        }
    }
}