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
 * 可配置权限资源面（细粒度 READ/WRITE 覆盖的最小单元）。
 * <p>
 * 仅收录「会改变 DNS 解析行为或安全策略」与「高危系统操作」的领域；
 * 纯只读监控展示与权限系统自身不在此枚举（见探查报告排除项）。
 * 新增资源面只需在此加一个枚举常量 + 在路由注册处打标，拦截器骨架零改动（红线2）。
 */
public enum Resource {

    /** 本地 Zone 区：改权威解析（增删改 Zone/记录/视图）。 */
    ZONE("zone", "本地 Zone 区"),

    /** 管控规则：黑白名单、规则源、域名分流（改拦截/放行策略）。 */
    RULES("rules", "管控规则"),

    /** 配置管理：server/上游/缓存/协议/AI filter/日志设置等经 /api/config 保存。 */
    CONFIG("config", "配置管理"),

    /** AI Engine：模型检查/版本更新等引擎动作。 */
    AI_ENGINE("aiEngine", "AI Engine"),

    /** 维护清理：清除统计/解析日志（不可逆数据操作）。 */
    MAINTENANCE("maintenance", "维护清理"),

    /** 授权管理：授权 Key、遥测、官方源启停/刷新。 */
    LICENSE("license", "授权管理"),

    /** 系统操作：重启/关闭（独立高危位 EXECUTE，默认仅 SUPER_ADMIN）。 */
    SYSTEM_OPS("systemOps", "系统操作"),

    /**
     * 审计日志（H8）：审计数据专用访问面——合规开启时收敛 audit 读取端点
     * （/api/v1/logs/audit、audit/verify、audit/reconcile）到本面；
     * VIEWER default=NONE 且 cap=NONE（彻底失去、不可自授），ADMIN 可被超管
     * 显式授予 READ，SUPER_ADMIN 角色默认 READ（审计面无 WRITE 语义，
     * 高危清空仍走 SUPER_ADMIN 专属路由 + B3 双人审批，不经本面）。
     * 合规关闭时本面按普通面规则回退（VIEWER READ），历史行为逐字节不变。
     */
    AUDIT("audit", "审计日志");

    private final String key;
    private final String label;

    Resource(String key, String label) {
        this.key = key;
        this.label = label;
    }

    /** 持久化键（sys_user_permissions.resource 列）。 */
    public String key() {
        return key;
    }

    /** 前端展示名。 */
    public String label() {
        return label;
    }

    /**
     * 按持久化键解析；未知键返回 null（安全：不落入任何面）。
     * <p>
     * **大小写不敏感**（{@code systemOps/aiEngine} 是驼峰键，前端 URL/body 传入
     * 可能大小写不一，若只按小写匹配则永远解不到 → 一律返回未知，导致权限对话框
     * 保存 aiEngine/systemOps 面覆盖时 400，与红线"细粒度权限可覆盖"冲突）。
     */
    public static Resource fromKey(String key) {
        if (key == null) {
            return null;
        }
        String k = key.trim();
        for (Resource r : values()) {
            if (r.key.equalsIgnoreCase(k)) {
                return r;
            }
        }
        return null;
    }

}