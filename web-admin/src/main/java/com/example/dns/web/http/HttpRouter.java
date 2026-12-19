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

package com.example.dns.web.http;

import com.example.dns.web.auth.AuthService;
import com.example.dns.web.auth.Permission;
import com.example.dns.web.auth.PermissionService;
import com.example.dns.web.auth.Resource;
import com.example.dns.web.auth.Role;
import com.example.dns.web.auth.SecurityAuditFilter;
import com.example.dns.web.dto.ApiError;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsExchange;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/**
 * 轻量路由：方法+路径精确匹配，统一处理 Bearer 鉴权、RBAC 权限、CORS、JSON 错误封装与异常兜底。
 * 处理器在虚拟线程上执行（HttpServer executor 由装配方指定 Thread.ofVirtual）。
 * 另支持路径模板（形如 /a/{id}/b）：精确路由未命中时回退模板匹配，
 * 路径参数并入 query map（同名时覆盖 query 参数）。
 *
 * <p><b>RBAC：</b>每条受保护路由携带最小角色要求——GET 默认 {@link Role#VIEWER}（只读），
 * 写方法默认 {@link Role#ADMIN}；用户管理等敏感接口显式要求 {@link Role#SUPER_ADMIN}。
 * 角色等级不满足时返回 403（越权探测由 {@link SecurityAuditFilter} 留痕）。</p>
 */
public final class HttpRouter {

    @FunctionalInterface
    public interface Handler {
        void handle(HttpExchange exchange, Map<String, String> query) throws Exception;
    }

    /** 认证通过后写入 exchange 属性，供处理器读取真实操作人/角色。 */
    public static final String ATTR_SESSION = "yd.auth.session";

    private record RouteKey(String method, String path) {
    }

    private record Route(boolean requiresAuth, Role minRole, Resource resource,
                         Permission requiredPermission, Handler handler) {
    }

    private record TemplateRoute(String method, String[] segments, Route route) {
    }

    private record TemplateMatch(Route route, Map<String, String> pathParams) {
    }

    private final Map<RouteKey, Route> routes = new ConcurrentHashMap<>();
    private final List<TemplateRoute> templateRoutes = new CopyOnWriteArrayList<>();
    private final AuthService auth;
    private final boolean devCors;
    /**
     * 安全事件审计过滤器（可为 null：未启用 SQLite 持久化时无审计）。
     * 负责把路由层的 401（Bearer 校验失败）与 403（业务越权拒绝）写入审计 VIP 通道。
     */
    private final SecurityAuditFilter securityAudit;
    /** 是否强制首次改密（仅生产装配开启；默认 false 保证测试/旧装配行为不变）。 */
    private boolean enforcePasswordChange;
    /** 细粒度权限服务（null 时资源面路由退化为角色等级判定）。 */
    private PermissionService permissionService;
    /** 等保二级：是否注入 HSTS（默认关闭，关闭时零行为变化）。 */
    private BooleanSupplier hstsEnabled = () -> false;
    /** 等保二级：前置反代模式是否强制 X-Forwarded-Proto=https（默认关闭）。 */
    private BooleanSupplier requireHttps = () -> false;
    /**
     * B2 闸门 B：合规已开启但管理面监听不满足安全态（明文/未配证书/未配反代）时
     * 对全部请求 fail-closed（默认关闭，关闭时零行为变化）。
     */
    private BooleanSupplier insecureListenerReject = () -> false;
    /** B2/H5：可信反代源 CIDR 白名单（回环恒可信；默认空列表=仅回环）。 */
    private Supplier<List<String>> trustedProxies = List::of;

    public HttpRouter(AuthService auth) {
        this(auth, true);
    }

    public HttpRouter(AuthService auth, boolean devCors) {
        this(auth, devCors, null);
    }

    /**
     * 带安全审计的构造器。
     *
     * @param auth          认证服务
     * @param devCors       是否开启开发态 CORS
     * @param securityAudit 安全事件审计过滤器；null 时行为与旧构造器完全一致
     */
    public HttpRouter(AuthService auth, boolean devCors, SecurityAuditFilter securityAudit) {
        this.auth = auth;
        this.devCors = devCors;
        this.securityAudit = securityAudit;
    }

    /** 开启强制首次改密闸门：会话标记需改密时，除白名单接口外一律 403。 */
    public HttpRouter enforcePasswordChange(boolean value) {
        this.enforcePasswordChange = value;
        return this;
    }

    /** 注入细粒度权限服务（资源面 READ/WRITE 判定；null 时退化为角色等级判定）。 */
    public HttpRouter permissionService(PermissionService service) {
        this.permissionService = service;
        return this;
    }

    /**
     * 注入等保二级 Web 安全策略（HSTS / 前置反代 X-Forwarded-Proto 校验）。
     * 供应器每次请求读取当前配置快照，合规开关切换即时生效。
     *
     * @param hstsEnabled 是否注入 Strict-Transport-Security（null 视为关闭）
     * @param requireHttps 是否要求请求为 HTTPS 或 X-Forwarded-Proto=https（null 视为关闭）
     * @return this
     */
    public HttpRouter securityPolicy(BooleanSupplier hstsEnabled, BooleanSupplier requireHttps) {
        return securityPolicy(hstsEnabled, requireHttps, null, null);
    }

    /**
     * 注入等保二级 Web 安全策略（B2 完整版：HSTS / 反代 XFP 校验 /
     * 监听不安全态 fail-closed / 可信反代源白名单）。
     *
     * @param hstsEnabled           是否注入 Strict-Transport-Security（null 视为关闭）
     * @param requireHttps          是否要求请求为 HTTPS 或可信来源 X-Forwarded-Proto=https（null 视为关闭）
     * @param insecureListenerReject 合规开启且监听不安全时是否拒绝全部请求（null 视为关闭）
     * @param trustedProxies        可信反代源 CIDR 白名单供应器（null 视为仅回环）
     * @return this
     */
    public HttpRouter securityPolicy(BooleanSupplier hstsEnabled, BooleanSupplier requireHttps,
                                     BooleanSupplier insecureListenerReject,
                                     Supplier<List<String>> trustedProxies) {
        this.hstsEnabled = hstsEnabled == null ? () -> false : hstsEnabled;
        this.requireHttps = requireHttps == null ? () -> false : requireHttps;
        this.insecureListenerReject =
                insecureListenerReject == null ? () -> false : insecureListenerReject;
        this.trustedProxies = trustedProxies == null ? List::of : trustedProxies;
        return this;
    }

    /**
     * 应用等保二级 Web 安全策略（由 WebAdminServer 在路由分发/静态资源前调用）。
     *
     * @param exchange 请求
     * @return true 继续处理；false 已返回 403 LISTENER_NOT_SECURE 或 400 HTTPS_REQUIRED
     * @throws IOException 响应写出失败
     */
    public boolean applySecurity(HttpExchange exchange) throws IOException {
        // B2 闸门 B（fail-closed 兜底）：合规开启而监听仍为明文/无证书/无反代时，
        // 拒绝一切管理面请求——覆盖「改配置文件热加载绕过闸门 A」的路径。
        // H7：本方法在 dispatch 之前返回 false，绕过后置 403 钩子（afterHandler），
        // 必须就地留痕（仅合规开启时两个分支可达——供应器本身由 level2 驱动）
        if (insecureListenerReject.getAsBoolean()) {
            if (securityAudit != null) {
                securityAudit.onTlsPolicyRejected(exchange, "LISTENER_NOT_SECURE",
                        "合规开启但管理面监听未满足安全态（明文/无证书/无反代）");
            }
            respondJson(exchange, 403, ApiError.of("LISTENER_NOT_SECURE",
                    "等保合规已开启，但管理面监听未满足安全态（明文或未配证书/反代），"
                            + "已拒绝访问；请配置 web.tls 证书或启用 terminatedByProxy 后重启管理面监听"));
            return false;
        }
        if (requireHttps.getAsBoolean() && !isSecureRequest(exchange)) {
            if (securityAudit != null) {
                securityAudit.onTlsPolicyRejected(exchange, "HTTPS_REQUIRED",
                        "以明文 HTTP 访问已启用 HTTPS 的管理面");
            }
            respondJson(exchange, 400, ApiError.of("HTTPS_REQUIRED",
                    "管理面已启用 HTTPS，请通过 HTTPS 访问"));
            return false;
        }
        if (hstsEnabled.getAsBoolean()) {
            exchange.getResponseHeaders().set("Strict-Transport-Security",
                    "max-age=31536000; includeSubDomains");
        }
        return true;
    }

    /**
     * 判断请求是否已加密（B2 重写）：内置 HttpsExchange 恒可信；
     * 否则仅当远端为<b>回环或命中可信反代源白名单</b>时才采信
     * {@code X-Forwarded-Proto}，且取<b>最后一跳</b>语义（每经一跳代理 append，
     * 最右值由最近一跳可信代理写入；单值内多段按逗号取末段）——
     * 非可信远端的伪造头一律忽略，多值头不得被首值绕过。
     */
    private boolean isSecureRequest(HttpExchange exchange) {
        if (exchange instanceof HttpsExchange) {
            return true;
        }
        if (!isTrustedProxySource(exchange)) {
            return false;
        }
        String forwarded = lastForwardedValue(exchange, "X-Forwarded-Proto");
        return forwarded != null && "https".equalsIgnoreCase(forwarded.trim());
    }

    /** 远端是否为回环或命中 trustedProxies 白名单（非法 CIDR 条目防御性跳过）。 */
    private boolean isTrustedProxySource(HttpExchange exchange) {
        java.net.InetSocketAddress remote = exchange.getRemoteAddress();
        java.net.InetAddress address = remote == null ? null : remote.getAddress();
        if (address == null) {
            return false;
        }
        if (address.isLoopbackAddress()) {
            return true;
        }
        List<String> cidrs = trustedProxies.get();
        if (cidrs == null || cidrs.isEmpty()) {
            return false;
        }
        String host = address.getHostAddress();
        for (String cidr : cidrs) {
            try {
                if (com.example.dns.filter.client.ClientMatcher.of(cidr).matches(host)) {
                    return true;
                }
            } catch (RuntimeException ignored) {
                // 配置期 ConfigValidator 已拒绝非法 CIDR；此处仅防御运行时脏数据
            }
        }
        return false;
    }

    /**
     * 读取转发头的「最后一跳」值：优先取头列表末元素；单元素内含逗号时
     * 取末段（如 {@code "https, http"} → {@code "http"}）。
     */
    private static String lastForwardedValue(HttpExchange exchange, String name) {
        List<String> values = exchange.getRequestHeaders().get(name);
        if (values == null || values.isEmpty()) {
            return null;
        }
        String last = values.get(values.size() - 1);
        if (last == null) {
            return null;
        }
        int comma = last.lastIndexOf(',');
        return comma >= 0 ? last.substring(comma + 1).trim() : last.trim();
    }

    public HttpRouter get(String path, Handler handler) {
        return add("GET", path, true, Role.VIEWER, handler);
    }

    public HttpRouter post(String path, Handler handler) {
        return add("POST", path, true, Role.ADMIN, handler);
    }

    public HttpRouter put(String path, Handler handler) {
        return add("PUT", path, true, Role.ADMIN, handler);
    }

    public HttpRouter delete(String path, Handler handler) {
        return add("DELETE", path, true, Role.ADMIN, handler);
    }

    public HttpRouter anonymous(String method, String path, Handler handler) {
        return add(method, path, false, Role.VIEWER, handler);
    }

    /** 旧签名：按 HTTP 方法推断最小角色（GET→VIEWER，其余→ADMIN）。 */
    public HttpRouter add(String method, String path, boolean requiresAuth, Handler handler) {
        return add(method, path, requiresAuth, defaultRoleFor(method), handler);
    }

    public HttpRouter add(String method, String path, boolean requiresAuth, Role minRole,
                          Handler handler) {
        routes.put(new RouteKey(method, path),
                new Route(requiresAuth, minRole, null, null, handler));
        return this;
    }

    /** 仅 SUPER_ADMIN 可访问的精确路由（用户管理/Token/权限配置，固定不开放为可配置面）。 */
    public HttpRouter superAdmin(String method, String path, Handler handler) {
        return add(method, path, true, Role.SUPER_ADMIN, handler);
    }

    /**
     * 注册可配置资源面路由（细粒度 READ/WRITE）：GET→READ、写方法→WRITE；
     * minRole 恒 VIEWER（登录即可进入判定，最终权限由资源面 effective 决定）。
     *
     * @param resource 所属资源面（拦截器据此查用户覆盖/角色默认）
     */
    public HttpRouter res(String method, String path, Resource resource, Handler handler) {
        Permission need = "GET".equalsIgnoreCase(method) ? Permission.READ : Permission.WRITE;
        routes.put(new RouteKey(method, path),
                new Route(true, Role.VIEWER, resource, need, handler));
        return this;
    }

    /** 注册可配置资源面的路径模板路由（细粒度 READ/WRITE）。 */
    public HttpRouter resTemplate(String method, String pattern, Resource resource,
                                  Handler handler) {
        Permission need = "GET".equalsIgnoreCase(method) ? Permission.READ : Permission.WRITE;
        String normalized = pattern.startsWith("/") ? pattern.substring(1) : pattern;
        templateRoutes.add(new TemplateRoute(method, normalized.split("/"),
                new Route(true, Role.VIEWER, resource, need, handler)));
        return this;
    }

    /** 注册系统操作路由（独立高危位 EXECUTE，默认仅 SUPER_ADMIN）。 */
    public HttpRouter systemOp(String method, String path, Handler handler) {
        routes.put(new RouteKey(method, path),
                new Route(true, Role.VIEWER, Resource.SYSTEM_OPS, Permission.EXECUTE, handler));
        return this;
    }

    /**
     * 注册路径模板路由（如 {@code /api/v1/rules/sources/{sourceId}/refresh}）。
     * {@code {name}} 段捕获的值并入 handler 的 query map（覆盖同名 query 参数）。
     */
    public HttpRouter template(String method, String pattern, Handler handler) {
        return template(method, pattern, defaultRoleFor(method), handler);
    }

    /** 注册带最小角色要求的路径模板路由。 */
    public HttpRouter template(String method, String pattern, Role minRole, Handler handler) {
        String normalized = pattern.startsWith("/") ? pattern.substring(1) : pattern;
        templateRoutes.add(new TemplateRoute(method, normalized.split("/"),
                new Route(true, minRole, null, null, handler)));
        return this;
    }

    /** 仅 SUPER_ADMIN 可访问的模板路由。 */
    public HttpRouter superAdminTemplate(String method, String pattern, Handler handler) {
        return template(method, pattern, Role.SUPER_ADMIN, handler);
    }

    private static Role defaultRoleFor(String method) {
        return "GET".equalsIgnoreCase(method) ? Role.VIEWER : Role.ADMIN;
    }

    private TemplateMatch matchTemplate(String method, String path) {
        if (templateRoutes.isEmpty()) {
            return null;
        }
        String[] actual = path.startsWith("/") ? path.substring(1).split("/") : path.split("/");
        for (TemplateRoute candidate : templateRoutes) {
            if (!candidate.method().equals(method)
                    || candidate.segments().length != actual.length) {
                continue;
            }
            Map<String, String> params = new HashMap<>();
            boolean matched = true;
            for (int i = 0; i < actual.length; i++) {
                String segment = candidate.segments()[i];
                if (segment.length() > 2 && segment.charAt(0) == '{'
                        && segment.charAt(segment.length() - 1) == '}') {
                    if (actual[i].isEmpty()) {
                        matched = false;
                        break;
                    }
                    params.put(segment.substring(1, segment.length() - 1), actual[i]);
                } else if (!segment.equals(actual[i])) {
                    matched = false;
                    break;
                }
            }
            if (matched) {
                return new TemplateMatch(candidate.route(), params);
            }
        }
        return null;
    }

    /**
     * 管理面安全响应头（防公网暴露双保险之一，与 robots.txt 互补）：
     * <ul>
     *   <li>{@code X-Robots-Tag: noindex, nofollow, noarchive} —— 专杀搜索引擎收录，
     *       优先级高于 robots.txt（Bing/Google 均认）；</li>
     *   <li>{@code X-Frame-Options: DENY} —— 禁止被嵌入 iframe（防点击劫持）；</li>
     *   <li>{@code X-Content-Type-Options: nosniff} —— 禁止 MIME 嗅探。</li>
     * </ul>
     * 由 {@link #dispatch} 入口与 {@code WebAdminServer.staticAsset} 两处调用，
     * 覆盖管理面全部响应（页面/API/错误码一律携带）。须在 sendResponseHeaders 之前调用。
     */
    public static void applySecurityHeaders(HttpExchange exchange) {
        exchange.getResponseHeaders().set("X-Robots-Tag", "noindex, nofollow, noarchive");
        exchange.getResponseHeaders().set("X-Frame-Options", "DENY");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
    }

    public void dispatch(HttpExchange exchange) throws IOException {
        try {
            applySecurityHeaders(exchange);
            if (devCors) {
                exchange.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
                exchange.getResponseHeaders().add("Access-Control-Allow-Headers",
                        "Authorization, Content-Type");
                exchange.getResponseHeaders().add("Access-Control-Allow-Methods",
                        "GET, POST, PUT, DELETE, OPTIONS");
            }
            if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
                respond(exchange, 204, "");
                return;
            }
            String path = exchange.getRequestURI().getPath();
            if (path.length() > 1 && path.endsWith("/")) {
                path = path.substring(0, path.length() - 1);
            }
            Route route = routes.get(new RouteKey(exchange.getRequestMethod(), path));
            Map<String, String> pathParams = null;
            if (route == null) {
                TemplateMatch match = matchTemplate(exchange.getRequestMethod(), path);
                if (match != null) {
                    route = match.route();
                    pathParams = match.pathParams();
                }
            }
            if (route == null) {
                respondJson(exchange, 404, ApiError.of("NOT_FOUND",
                        "未知接口: " + exchange.getRequestMethod() + " " + path));
                return;
            }
            if (route.requiresAuth()) {
                AuthService.Session session = auth == null ? null
                        : auth.validate(bearerToken(exchange));
                if (session == null) {
                    // 等保审计：Bearer 缺失/失效的 401 必须留痕（暴力破解探测的常见信号）
                    if (securityAudit != null) {
                        securityAudit.onLoginFailed(exchange, null,
                                "Bearer 令牌缺失或无效（requiresAuth 路由）");
                    }
                    respondJson(exchange, 401, ApiError.of("UNAUTHORIZED",
                            "未登录或 token 已过期"));
                    return;
                }
                if (enforcePasswordChange && session.passwordChangeRequired()
                        && !isPasswordChangeAllowed(path)) {
                    // 强制改密闸门（后端不可绕过，F12 绕不过）：409 冲突 + PASSWORD_CHANGE_REQUIRED
                    respondJson(exchange, 409, ApiError.of("PASSWORD_CHANGE_REQUIRED",
                            "首次登录需先修改默认密码"));
                    return;
                }
                Role actual = Role.parse(session.role());
                if (route.resource() != null && permissionService != null) {
                    // 细粒度资源面判定：用户自定义 > 角色默认，截断到角色上限（红线1/3）
                    Permission need = route.requiredPermission();
                    Permission effective = permissionService.effective(
                            session.username(), actual, route.resource());
                    if (!effective.satisfies(need)) {
                        // H8：拦截器层资源面 403 就地留痕——既有 afterHandler（:484）只在
                        // 处理器正常返回后检查响应码，本分支提前 return 会绕过该钩子，
                        // 导致 RBAC 越权探测无痕（P0 FORBIDDEN_ACCESS 语义缺口补齐）。
                        // P1 全局约束：本留痕为 H8 新增埋点，受 level2 门控——
                        // 关闭时静默（回归历史「拦截器 403 无痕」行为）；P0 afterHandler
                        // 对 handler 内业务 403 的留痕不受影响
                        if (securityAudit != null && securityAudit.level2Enabled()) {
                            securityAudit.onForbiddenAccess(securityAudit.clientIp(exchange),
                                    session.username(), String.valueOf(exchange.getRequestURI()));
                        }
                        respondJson(exchange, 403, ApiError.of("FORBIDDEN",
                                "无权访问 " + route.resource().label()
                                        + "（需 " + need.label() + "，当前 "
                                        + effective.label() + "）"));
                        return;
                    }
                } else if (!actual.satisfies(route.minRole())) {
                    // 403 越权：拦截器层就地留痕（同上；P1 全局约束——level2 门控，关闭静默）
                    if (securityAudit != null && securityAudit.level2Enabled()) {
                        securityAudit.onForbiddenAccess(securityAudit.clientIp(exchange),
                                session.username(), String.valueOf(exchange.getRequestURI()));
                    }
                    respondJson(exchange, 403, ApiError.of("FORBIDDEN",
                            "当前角色无权访问该接口"));
                    return;
                }
                exchange.setAttribute(ATTR_SESSION, session);
            }
            Map<String, String> params = parseQuery(exchange.getRequestURI().getRawQuery());
            if (pathParams != null) {
                params.putAll(pathParams); // 路径参数优先，覆盖同名 query 参数
            }
            route.handler().handle(exchange, params);
            // 等保审计：处理器返回后检查响应码，403（越权探测/业务拒绝）写入审计
            if (securityAudit != null) {
                securityAudit.afterHandler(exchange);
            }
        } catch (ServiceBusyException e) {
            // 写锁竞争超时的统一兜底（各 Controller 正常应已捕获映射 503）：
            // 漏 catch 到这里时同样按 503 降级，绝不让管理面请求假死挂起
            respondJson(exchange, 503, ApiError.of("SERVICE_BUSY",
                    e.getMessage() == null ? "系统正忙，请稍后重试" : e.getMessage()));
        } catch (Exception e) {
            // 500 兜底脱敏（信息泄露红线）：异常 getMessage() 可能回显文件系统绝对
            // 路径（如 ENAMETOOLONG 的 FileSystemException），绝不下发前端；
            // 详细堆栈只写本地 ERROR 日志
            System.err.println("[ERROR] 未处理异常 " + exchange.getRequestURI().getPath()
                    + ": " + e);
            e.printStackTrace(System.err);
            respondJson(exchange, 500,
                    ApiError.of("INTERNAL_ERROR", e.getClass().getSimpleName()));
        } finally {
            exchange.close();
        }
    }

    /** 强制改密豁免路径：查看自身、登出、改密（新旧路径）、登录本身。 */
    private static boolean isPasswordChangeAllowed(String path) {
        return "/api/auth/me".equals(path)
                || "/api/auth/logout".equals(path)
                || "/api/v1/admin/users/change-password".equals(path)
                || "/api/auth/change-password".equals(path)
                || "/api/auth/login".equals(path);
    }

    /** 读取本次请求解析出的会话（匿名/未鉴权返回 null）。 */
    public static AuthService.Session sessionOf(HttpExchange exchange) {
        Object attr = exchange.getAttribute(ATTR_SESSION);
        return attr instanceof AuthService.Session session ? session : null;
    }

    /** 读取真实操作人用户名（会话/Trace 用户；未知为 anonymous）。 */
    public static String operatorOf(HttpExchange exchange) {
        AuthService.Session session = sessionOf(exchange);
        return session == null ? "anonymous" : session.username();
    }

    public static String bearerToken(HttpExchange exchange) {
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        if (header == null || !header.startsWith("Bearer ")) {
            return null;
        }
        return header.substring("Bearer ".length()).trim();
    }

    public static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> params = new HashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return params;
        }
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq < 0) {
                params.put(URLDecoder.decode(pair, StandardCharsets.UTF_8), "");
            } else {
                params.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                        URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
            }
        }
        return params;
    }

    public static void respondJson(HttpExchange exchange, int status, Object body) throws IOException {
        respond(exchange, status, JsonSupport.write(body), "application/json; charset=utf-8");
    }

    public static void respond(HttpExchange exchange, int status, String body) throws IOException {
        respond(exchange, status, body, "application/json; charset=utf-8");
    }

    public static void respond(HttpExchange exchange, int status, String body, String contentType)
            throws IOException {
        byte[] bytes = JsonSupport.utf8(body);
        exchange.getResponseHeaders().add("Content-Type", contentType);
        if (status == 204) {
            exchange.sendResponseHeaders(204, -1);
            return;
        }
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}