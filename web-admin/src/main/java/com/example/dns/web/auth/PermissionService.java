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

package com.example.dns.web.auth;

import com.example.dns.storage.AuditLogService;
import com.example.dns.storage.SysUserRecord;
import com.example.dns.storage.UserStoreService;

import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 细粒度权限判定与覆盖管理。
 * <p>
 * 读路径（RBAC 拦截器 / {@code /api/auth/me}）：按「用户自定义 &gt; 角色默认」求有效权限，
 * 并截断到角色上限（红线3：VIEWER 无法自授写、任何人不能借此提升为 SUPER_ADMIN 专属能力）。
 * 写路径（SUPER_ADMIN 配置他人权限）：校验不超角色上限、写覆盖、记审计（变更前后）、失效缓存。
 * <p>
 * 新增资源面只需 {@link Resource} 加枚举 + 路由打标，本类与拦截器骨架零改动（红线2）。
 */
public final class PermissionService {

    private final UserStoreService store;
    private final AuditLogService auditLog;
    /** H8：合规开关供应器（null 视为关闭 → AUDIT 面按普通面规则，历史行为）。 */
    private final java.util.function.BooleanSupplier level2;
    /** username → (resource → permission) 覆盖缓存；权限变更时失效。 */
    private final ConcurrentHashMap<String, Map<String, Permission>> overrideCache =
            new ConcurrentHashMap<>();

    public PermissionService(UserStoreService store, AuditLogService auditLog) {
        this(store, auditLog, null);
    }

    /**
     * 注入合规开关（生产装配使用；H8 审计面专用权限判定）。
     *
     * @param level2 合规开关供应器（null 视为关闭 → AUDIT 面历史规则）
     */
    public PermissionService(UserStoreService store, AuditLogService auditLog,
                             java.util.function.BooleanSupplier level2) {
        this.store = store;
        this.auditLog = auditLog;
        this.level2 = level2 == null ? () -> false : level2;
    }

    /** 某用户在某资源面的有效权限（角色默认回退 + 上限截断；H8 带合规开关）。 */
    public Permission effective(String username, Role role, Resource resource) {
        Permission override = overrides(username).get(resource.key());
        return PermissionPolicy.effective(role, resource, override, level2.getAsBoolean());
    }

    /** 某用户在全部资源面的有效权限（me 返回，供前端按钮控制；H8 带合规开关）。 */
    public Map<String, String> effectiveAll(String username, Role role) {
        Map<String, Permission> overrides = overrides(username);
        Map<String, String> out = new LinkedHashMap<>();
        for (Resource r : Resource.values()) {
            out.put(r.key(), PermissionPolicy.effective(role, r, overrides.get(r.key()),
                    level2.getAsBoolean()).name());
        }
        return out;
    }

    /** 某用户全部资源面覆盖（配置对话框回显）。 */
    public Map<String, String> rawOverrides(String username) throws SQLException {
        SysUserRecord user = store.findByUsername(username == null ? "" : username);
        if (user == null) {
            return Map.of();
        }
        return store.listPermissions(user.id());
    }

    /**
     * 保存某用户权限覆盖（仅 SUPER_ADMIN 调用方可达）：校验不超角色上限（红线3）、
     * 写覆盖（新增/变更 upsert、移除 delete）、记审计（操作人/目标/资源面/变更前后）、失效缓存。
     *
     * @param operator 操作人用户名
     * @param target   目标用户名
     * @param desired  resource → permission（null/空串 = 删除该覆盖，回角色默认）
     */
    public void saveOverrides(String operator, String target,
                              Map<String, String> desired) throws SQLException {
        SysUserRecord user = store.findByUsername(target == null ? "" : target);
        if (user == null) {
            throw new IllegalArgumentException("用户不存在");
        }
        Role role = Role.parse(user.role());
        Map<String, String> before = store.listPermissions(user.id());
        Map<String, String> after = new LinkedHashMap<>(before);
        for (Map.Entry<String, String> entry : desired.entrySet()) {
            Resource resource = Resource.fromKey(entry.getKey());
            if (resource == null) {
                throw new IllegalArgumentException("未知资源面: " + entry.getKey());
            }
            String raw = entry.getValue();
            if (raw == null || raw.isBlank()) {
                after.remove(resource.key());
                continue;
            }
            if (!Permission.isValid(raw)) {
                throw new IllegalArgumentException("非法权限档位: " + raw);
            }
            Permission permission = Permission.parse(raw);
            Permission cap = PermissionPolicy.cap(role, resource, level2.getAsBoolean());
            if (permission.level() > cap.level()) {
                throw new IllegalArgumentException("角色 " + role.name() + " 在 "
                        + resource.label() + " 的权限上限为 " + cap.label()
                        + "，无法设为 " + permission.label());
            }
            after.put(resource.key(), permission.name());
        }
        for (Map.Entry<String, String> entry : after.entrySet()) {
            if (!entry.getValue().equals(before.get(entry.getKey()))) {
                store.upsertPermission(user.id(), entry.getKey(), entry.getValue());
            }
        }
        for (String key : before.keySet()) {
            if (!after.containsKey(key)) {
                store.deletePermission(user.id(), key);
            }
        }
        auditChanges(operator, user.username(), before, after);
        overrideCache.remove(user.username());
    }

    /** 权限变更审计：操作人、目标用户、资源面、变更前后。 */
    private void auditChanges(String operator, String target,
                              Map<String, String> before, Map<String, String> after) {
        if (auditLog == null) {
            return;
        }
        StringBuilder sb = new StringBuilder();
        for (Resource r : Resource.values()) {
            String b = before.getOrDefault(r.key(), "");
            String a = after.getOrDefault(r.key(), "");
            if (!b.equals(a)) {
                if (sb.length() > 0) {
                    sb.append("; ");
                }
                sb.append(r.key()).append(": ")
                        .append(b.isEmpty() ? "默认" : b)
                        .append(" -> ")
                        .append(a.isEmpty() ? "默认" : a);
            }
        }
        if (sb.length() == 0) {
            return; // 无实际变化不记审计
        }
        auditLog.record(operator == null ? "anonymous" : operator, "",
                "PERMISSION_UPDATE", target, sb.toString());
    }

    private Map<String, Permission> overrides(String username) {
        return overrideCache.computeIfAbsent(username == null ? "" : username, this::loadOverrides);
    }

    private Map<String, Permission> loadOverrides(String username) {
        try {
            SysUserRecord user = store.findByUsername(username);
            if (user == null) {
                return Map.of();
            }
            Map<String, Permission> out = new LinkedHashMap<>();
            for (Map.Entry<String, String> entry : store.listPermissions(user.id()).entrySet()) {
                out.put(entry.getKey(), Permission.parse(entry.getValue()));
            }
            return out;
        } catch (SQLException e) {
            return Map.of(); // 读失败按无覆盖（角色默认）降级，不阻断鉴权
        }
    }

    /** 使某用户覆盖缓存失效（权限变更/删用户后）。 */
    public void invalidate(String username) {
        if (username != null) {
            overrideCache.remove(username);
        }
    }
}