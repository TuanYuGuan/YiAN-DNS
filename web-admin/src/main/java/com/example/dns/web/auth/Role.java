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

/**
 * 系统角色分级（RBAC）。权限严格单调：SUPER_ADMIN ⊃ ADMIN ⊃ VIEWER。
 * <ul>
 *   <li>{@link #VIEWER}：只读，仅可查看状态/日志；</li>
 *   <li>{@link #ADMIN}：可管理 DNS 配置、规则、Zone，但不能增删用户；</li>
 *   <li>{@link #SUPER_ADMIN}：全权限（含用户管理与系统操作）。</li>
 * </ul>
 */
public enum Role {

    VIEWER(1, "只读"),
    ADMIN(2, "管理员"),
    SUPER_ADMIN(3, "超级管理员");

    private final int level;
    private final String label;

    Role(int level, String label) {
        this.level = level;
        this.label = label;
    }

    public int level() {
        return level;
    }

    public String label() {
        return label;
    }

    /** 当前角色是否满足要求的最小角色（等级 ≥ 要求等级）。 */
    public boolean satisfies(Role required) {
        return this.level >= (required == null ? VIEWER.level : required.level);
    }

    /**
     * 宽松解析：null/未知一律降级为 {@link #VIEWER}（最小权限原则，绝不因脏数据放大权限）。
     */
    public static Role parse(String value) {
        if (value == null) {
            return VIEWER;
        }
        String normalized = value.trim().toUpperCase(java.util.Locale.ROOT);
        for (Role role : values()) {
            if (role.name().equals(normalized)) {
                return role;
            }
        }
        return VIEWER;
    }

    /** 是否为合法角色名（供创建/编辑用户时校验）。 */
    public static boolean isValid(String value) {
        if (value == null) {
            return false;
        }
        String normalized = value.trim().toUpperCase(java.util.Locale.ROOT);
        for (Role role : values()) {
            if (role.name().equals(normalized)) {
                return true;
            }
        }
        return false;
    }
}