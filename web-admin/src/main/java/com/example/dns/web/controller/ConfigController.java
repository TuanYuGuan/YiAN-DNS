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

import com.example.dns.config.ConfigPersistenceException;
import com.example.dns.config.ConfigValidationException;
import com.example.dns.config.DnsConfigManager;
import com.example.dns.storage.AuditLogService;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.auth.Resource;
import com.example.dns.web.auth.Role;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.ConfigUpdateResponse;
import com.example.dns.web.dto.ValidationError;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.sun.net.httpserver.HttpExchange;


import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;

/**
 * 配置控制器：GET /api/config 当前配置树；PUT /api/config patch 深合并入运行时覆盖层（原子校验）。
 * 校验失败返回 400 + 字段级 errors，current 保持不变。
 * <p>
 * SQLite 持久化改造：配置修改（成功/校验失败/写盘失败）经 {@link AuditLogService}
 * 异步写 audit_logs 表，target 为 patch 顶层键集合，username 取当前会话。</p>
 * <p>
 * B2 闸门 A：合规开关不得在不安全监听（明文/无证书/无反代）上运行时开启；
 * H2：PSK 凭据一律脱敏回显；H3：关闭合规需 SUPER_ADMIN，模式切换记录 old→new。</p>
 */
public final class ConfigController {

    private final DnsConfigManager configManager;
    private final AuthService auth;
    private final AuditLogService auditLog;
    /** B2 闸门 A：当前管理面监听是否满足等保安全态（内置 HTTPS 或前置反代）。 */
    private final BooleanSupplier listenerSecure;

    public ConfigController(DnsConfigManager configManager) {
        this(configManager, null, null);
    }

    /**
     * 带审计注入的构造器。
     *
     * @param configManager 配置管理器
     * @param auth          认证服务（解析当前操作用户），可为 null
     * @param auditLog      操作日志服务，可为 null（未启用持久化）
     */
    public ConfigController(DnsConfigManager configManager, AuthService auth, AuditLogService auditLog) {
        this(configManager, auth, auditLog, () -> true);
    }

    /**
     * 完整构造器（B2）：注入监听器安全态供应器。
     *
     * @param listenerSecure 监听器是否满足等保安全态；false 时拒绝运行时开启合规
     */
    public ConfigController(DnsConfigManager configManager, AuthService auth, AuditLogService auditLog,
                            BooleanSupplier listenerSecure) {
        this.configManager = configManager;
        this.auth = auth;
        this.auditLog = auditLog;
        this.listenerSecure = listenerSecure == null ? () -> true : listenerSecure;
    }

    public void register(HttpRouter router) {
        router.res("GET", "/api/config", Resource.CONFIG, this::current);
        router.res("PUT", "/api/config", Resource.CONFIG, this::update);
    }

    private void current(HttpExchange exchange, Map<String, String> query) throws Exception {
        HttpRouter.respondJson(exchange, 200, sanitize(configManager.current().toTree()));
    }

    @SuppressWarnings("unchecked")
    private void update(HttpExchange exchange, Map<String, String> query) throws Exception {
        Map<String, Object> patch;
        try {
            patch = JsonSupport.readMap(exchange.getRequestBody());
        } catch (Exception e) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_JSON", "请求体不是合法 JSON 对象"));
            return;
        }
        if (patch == null || patch.isEmpty()) {
            HttpRouter.respondJson(exchange, 400, ApiError.of("BAD_REQUEST", "patch 不能为空"));
            return;
        }
        // 凭据不可经配置 API 修改：剥离 web.adminPassword（改密走 /api/auth/change-password）
        stripPasswordFromPatch(patch);
        // PSK 重置审计：在掩码保值回填之前提取「提交了新明文 PSK」的目标，
        // updateOverlay 成功后记 PSK_RESET（details 只含 target，不含明文，复用 P1-8 脱敏口径）
        List<String> pskResetTargets = extractPskResets(patch);
        // H2：前端回显的 PSK 掩码（******）不落盘——按当前配置保值回填，防止字面掩码覆盖真值
        preserveMaskedSecrets(patch);
        Object newLevel2 = level2Of(patch);
        Object oldLevel2 = level2Of(configManager.current().toTree());
        // B2 闸门 A：合规开启必须建立在安全态之上——启动即内置 HTTPS（listenerSecure）
        // 或目标配置为反代模式（terminatedByProxy=true，XFP 校验开合规后即时生效、
        // 监听器无需重建）均可开；「裸明文 + 无反代」一律拒绝并提示重启监听
        if (Boolean.TRUE.equals(newLevel2) && !Boolean.TRUE.equals(oldLevel2)
                && !listenerSecure.getAsBoolean() && !targetTerminatedByProxy(patch)) {
            recordAudit(exchange, patch, "CONFIG_REJECTED", "listener: insecure, enable level2 denied");
            HttpRouter.respondJson(exchange, 400, ApiError.of("LISTENER_NOT_SECURE",
                    "管理面监听当前不满足等保安全态（裸明文且未配反代），无法开启合规；"
                            + "请启用 web.tls.terminatedByProxy=true（反代模式可热切换）"
                            + "或配置 web.tls 证书后重启管理面监听"));
            return;
        }
        // H3：关闭合规（保护等级降级）仅 SUPER_ADMIN 可执行
        if (Boolean.FALSE.equals(newLevel2) && Boolean.TRUE.equals(oldLevel2)
                && !isSuperAdmin(exchange)) {
            recordAudit(exchange, patch, "CONFIG_REJECTED",
                    "disable level2 denied: requires SUPER_ADMIN");
            HttpRouter.respondJson(exchange, 403, ApiError.of("FORBIDDEN",
                    "关闭等保合规（保护等级降级）需要超级管理员权限"));
            return;
        }
        try {
            configManager.updateOverlay(patch);
            // H3：安全关键配置（合规模式切换）审计携带切换前保护等级与 old→new
            String note = "";
            if (newLevel2 != null && !newLevel2.equals(oldLevel2)) {
                note = "level2Enabled " + oldLevel2 + "->" + newLevel2
                        + "; previousProtection=level2:" + oldLevel2;
            }
            recordAudit(exchange, patch, "CONFIG_UPDATE", note);
            // PSK 重置审计：details 只含 target（如 yianlink.psk / upstreams[addr].psk），
            // 不含明文 PSK，复用 P1-8 脱敏口径与 H5 clientIp（remoteIp 已由 record 注入）
            for (String target : pskResetTargets) {
                auditLog.record(currentUsername(exchange), remoteIp(exchange),
                        "PSK_RESET", target, "action=reset");
            }
            HttpRouter.respondJson(exchange, 200,
                    ConfigUpdateResponse.ok(sanitize(configManager.current().toTree())));
        } catch (ConfigValidationException e) {
            recordAudit(exchange, patch, "CONFIG_REJECTED", "validation: " + summarize(e));
            HttpRouter.respondJson(exchange, 400,
                    ConfigUpdateResponse.failed(ValidationError.fromConfigErrors(e.errors())));
        } catch (ConfigPersistenceException e) {
            // 详细原因（磁盘 IO 异常可能含绝对路径）只进审计落库，绝不回显前端（信息泄露红线）
            recordAudit(exchange, patch, "CONFIG_PERSIST_FAILED", "error: " + e.getMessage());
            HttpRouter.respondJson(exchange, 500, ApiError.of("PERSIST_FAILED",
                    "配置持久化失败(" + e.getClass().getSimpleName() + ")"));
        }
    }

    /** 提取 patch 顶层键与操作用户，写一条审计日志（服务未启用时静默）。 */
    private void recordAudit(HttpExchange exchange, Map<String, Object> patch,
                             String action, String note) {
        if (auditLog == null) {
            return;
        }
        auditLog.record(currentUsername(exchange), remoteIp(exchange), action,
                String.join(",", patch.keySet()), note);
    }

    /** 当前会话角色（auth 缺失或令牌无效时按 VIEWER 最小权限）。 */
    private Role sessionRole(HttpExchange exchange) {
        if (auth == null) {
            return Role.VIEWER;
        }
        AuthService.Session session = auth.validate(HttpRouter.bearerToken(exchange));
        return session == null ? Role.VIEWER : Role.parse(session.role());
    }

    private boolean isSuperAdmin(HttpExchange exchange) {
        return sessionRole(exchange).satisfies(Role.SUPER_ADMIN);
    }

    /** 读取配置树/patch 中的 compliance.level2Enabled（缺失返回 null）。 */
    @SuppressWarnings("unchecked")
    private static Object level2Of(Map<String, Object> node) {
        Object compliance = node.get("compliance");
        if (compliance instanceof Map<?, ?> map) {
            return ((Map<String, Object>) map).get("level2Enabled");
        }
        return null;
    }

    /**
     * 目标配置（patch 合并语义）是否为反代模式：patch 显式携带 web.tls.terminatedByProxy
     * 时取 patch 值，否则回退当前配置——反代模式下 XFP 校验随合规开启即时生效，
     * 属闸门 A 允许的合法热切换路径。
     */
    @SuppressWarnings("unchecked")
    private boolean targetTerminatedByProxy(Map<String, Object> patch) {
        Object web = patch.get("web");
        if (web instanceof Map<?, ?> webMap) {
            Object tls = ((Map<String, Object>) webMap).get("tls");
            if (tls instanceof Map<?, ?> tlsMap
                    && tlsMap.get("terminatedByProxy") instanceof Boolean flag) {
                return flag;
            }
        }
        return configManager.current().web().tls().terminatedByProxy();
    }

    /** API 输出脱敏：adminPassword 整体掩码；PSK 一律下发脱敏预览（首 4 + `****` + 后 6），永不下发明文。 */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> sanitize(Map<String, Object> tree) {
        Object web = tree.get("web");
        if (web instanceof Map<?, ?> webMap) {
            ((Map<String, Object>) webMap).put("adminPassword", "******");
        }
        Object yianLink = tree.get("yianlink");
        if (yianLink instanceof Map<?, ?> yianLinkMap) {
            Object psk = yianLinkMap.get("psk");
            ((Map<String, Object>) yianLinkMap).put("psk", maskPsk(psk instanceof String s ? s : ""));
        }
        Object upstreams = tree.get("upstreams");
        if (upstreams instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> map && map.containsKey("psk")) {
                    Object psk = map.get("psk");
                    ((Map<String, Object>) map).put("psk", maskPsk(psk instanceof String s ? s : ""));
                }
            }
        }
        return tree;
    }

    /**
     * PSK 脱敏预览：首 4 + `****` + 后 6（共 14 字符展示），空返回空串。
     * `****` 与 Base64 字符集（A-Za-z0-9+/=）无交集，脱敏预览绝不可能被误判为合法 PSK。
     * 长度不足 10 时整体 `****`，避免短值泄露过多字符。
     */
    static String maskPsk(String psk) {
        if (psk == null || psk.isBlank()) {
            return "";
        }
        if (psk.length() < 10) {
            return "****";
        }
        return psk.substring(0, 4) + "****" + psk.substring(psk.length() - 6);
    }

    /**
     * 提取 patch 中「提交了新明文 PSK」的目标路径（非占位、非空），
     * 供 updateOverlay 成功后记 {@code PSK_RESET} 审计事件。必须在 {@link #preserveMaskedSecrets}
     * 之前调用——保值回填会把占位 {@code "******"} 替换为原值，届时无法区分「未修改」与「重置」。
     * details 只含 target 路径，不含 PSK 明文（P1-8 脱敏口径）。
     */
    @SuppressWarnings("unchecked")
    private static List<String> extractPskResets(Map<String, Object> patch) {
        List<String> targets = new ArrayList<>();
        Object yianLink = patch.get("yianlink");
        if (yianLink instanceof Map<?, ?> map) {
            Object psk = map.get("psk");
            if (psk instanceof String s && !s.isBlank() && !"******".equals(s)) {
                targets.add("yianlink.psk");
            }
        }
        Object upstreams = patch.get("upstreams");
        if (upstreams instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> map) {
                    Object psk = map.get("psk");
                    if (psk instanceof String s && !s.isBlank() && !"******".equals(s)) {
                        Object addr = map.get("address");
                        String a = addr instanceof String v ? v : "";
                        targets.add("upstreams[" + a + "].psk");
                    }
                }
            }
        }
        return targets;
    }

    /**
     * H2 掩码保值：patch 中出现 {@code "******"} 视为「前端回显未修改」——
     * yianlink 按当前值回填；upstreams 按 address 匹配当前条目回填原 PSK，
     * 无匹配原值时移除该键（绝不把字面掩码写入配置）。
     */
    @SuppressWarnings("unchecked")
    private void preserveMaskedSecrets(Map<String, Object> patch) {
        Object yianLink = patch.get("yianlink");
        if (yianLink instanceof Map<?, ?> map && "******".equals(map.get("psk"))) {
            ((Map<String, Object>) map).put("psk", configManager.current().yianlink().psk());
        }
        Object upstreams = patch.get("upstreams");
        if (upstreams instanceof List<?> list) {
            Map<String, String> originalByAddress = new HashMap<>();
            for (var entry : configManager.current().upstreams()) {
                if (entry.psk() != null) {
                    originalByAddress.put(entry.address(), entry.psk());
                }
            }
            for (Object item : list) {
                if (item instanceof Map<?, ?> map && "******".equals(map.get("psk"))) {
                    String address = map.get("address") instanceof String value ? value : "";
                    String original = originalByAddress.get(address);
                    if (original != null) {
                        ((Map<String, Object>) map).put("psk", original);
                    } else {
                        ((Map<String, Object>) map).remove("psk");
                    }
                }
            }
        }
    }

    /** 从配置更新 patch 中剥离 web.adminPassword（凭据只能走改密接口，不能经配置 API 写）。 */
    @SuppressWarnings("unchecked")
    private static void stripPasswordFromPatch(Map<String, Object> patch) {
        Object web = patch.get("web");
        if (web instanceof Map<?, ?> webMap) {
            ((Map<String, Object>) webMap).remove("adminPassword");
        }
    }

    /** 管理面客户端 IP。 */
    private static String remoteIp(HttpExchange exchange) {
        return exchange.getRemoteAddress() == null
                ? "" : exchange.getRemoteAddress().getAddress().getHostAddress();
    }

    private String currentUsername(HttpExchange exchange) {
        if (auth == null) {
            return "anonymous";
        }
        AuthService.Session session = auth.validate(HttpRouter.bearerToken(exchange));
        return session == null ? "anonymous" : session.username();
    }

    private static String summarize(ConfigValidationException e) {
        StringBuilder sb = new StringBuilder();
        e.errors().forEach(error -> sb.append(error.path()).append("; "));
        return sb.toString();
    }
}