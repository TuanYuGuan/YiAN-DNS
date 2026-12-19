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
 * 角色默认权限与权限上限（cap）策略——细粒度权限判定的纯函数核心。
 * <p>
 * 判定顺序（红线3）：{@code 用户自定义 > 角色默认}，但用户自定义<b>永远被截断到角色上限</b>，
 * 因此 VIEWER 无论如何自定义都无法获得写权限、任何人都无法借此提升到 SUPER_ADMIN 专属能力。
 * <ul>
 *   <li>VIEWER：所有普通面 cap=READ（只读）、default=READ；系统操作 NONE；</li>
 *   <li>ADMIN：普通面 cap=WRITE、default=WRITE（授权面 default=READ 需单独授予）；系统操作 default=NONE、cap=EXECUTE（可被授予）；</li>
 *   <li>SUPER_ADMIN：全满（普通面 WRITE、系统操作 EXECUTE）。</li>
 * </ul>
 * 新增资源面无需改本策略：普通面自动套用「普通面规则」，仅系统操作是特例（红线2）。
 */
public final class PermissionPolicy {

    private PermissionPolicy() {
    }

    /** 角色对某资源面的权限上限（用户自定义不可超过）。 */
    public static Permission cap(Role role, Resource resource) {
        return cap(role, resource, false);
    }

    /**
     * 角色对某资源面的权限上限（用户自定义不可超过）。
     * <p>H8：{@code level2=true} 时 {@link Resource#AUDIT} 为特例面——VIEWER cap=NONE
     * （彻底失去审计读且不可被授予）、ADMIN cap=READ（超管可显式授予）、
     * SUPER_ADMIN cap=READ（审计面无 WRITE 语义）。{@code level2=false} 时按普通面
     * 规则回退，历史行为逐字节不变。</p>
     */
    public static Permission cap(Role role, Resource resource, boolean level2) {
        boolean systemOps = resource == Resource.SYSTEM_OPS;
        if (level2 && resource == Resource.AUDIT) {
            return switch (role == null ? Role.VIEWER : role) {
                case SUPER_ADMIN, ADMIN -> Permission.READ;
                case VIEWER -> Permission.NONE;
            };
        }
        return switch (role == null ? Role.VIEWER : role) {
            case SUPER_ADMIN -> systemOps ? Permission.EXECUTE : Permission.WRITE;
            case ADMIN -> systemOps ? Permission.EXECUTE : Permission.WRITE;
            case VIEWER -> systemOps ? Permission.NONE : Permission.READ;
        };
    }

    /** 角色对某资源面的默认权限（用户未自定义时的回退）。 */
    public static Permission defaultOf(Role role, Resource resource) {
        return defaultOf(role, resource, false);
    }

    /**
     * 角色对某资源面的默认权限（用户未自定义时的回退）。
     * <p>H8：{@code level2=true} 时 AUDIT 面 SUPER_ADMIN=READ、ADMIN=NONE、VIEWER=NONE
     * （审计数据专用访问控制：默认拒绝，须超管显式授予）；{@code level2=false} 时按
     * 普通面规则（VIEWER=READ），合规关闭完全回归历史。</p>
     */
    public static Permission defaultOf(Role role, Resource resource, boolean level2) {
        boolean systemOps = resource == Resource.SYSTEM_OPS;
        if (level2 && resource == Resource.AUDIT) {
            return switch (role == null ? Role.VIEWER : role) {
                case SUPER_ADMIN -> Permission.READ;
                case ADMIN, VIEWER -> Permission.NONE;
            };
        }
        return switch (role == null ? Role.VIEWER : role) {
            case SUPER_ADMIN -> systemOps ? Permission.EXECUTE : Permission.WRITE;
            case ADMIN -> {
                if (systemOps) {
                    yield Permission.NONE;      // 系统操作默认仅 SUPER_ADMIN
                }
                if (resource == Resource.LICENSE) {
                    yield Permission.READ;      // 授权敏感：ADMIN 默认只读，可单独授予读写
                }
                yield Permission.WRITE;         // DNS 配置/规则/Zone/AI/维护：ADMIN 默认读写
            }
            case VIEWER -> systemOps ? Permission.NONE : Permission.READ;
        };
    }

    /**
     * 有效权限 = 用户自定义（若有）否则角色默认，再截断到角色上限。
     *
     * @param role     用户角色
     * @param resource 资源面
     * @param override 用户自定义档位（null 表示未配置）
     * @return 生效档位（保证 ≤ cap，红线3）
     */
    public static Permission effective(Role role, Resource resource, Permission override) {
        return effective(role, resource, override, false);
    }

    /** H8 重载：带合规开关的有效权限判定（AUDIT 面特例仅开关开启时生效）。 */
    public static Permission effective(Role role, Resource resource, Permission override,
                                       boolean level2) {
        Permission cap = cap(role, resource, level2);
        Permission chosen = override != null ? override : defaultOf(role, resource, level2);
        return chosen.level() > cap.level() ? cap : chosen;
    }
}