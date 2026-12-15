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
 * API Token 鉴权端口：{@link AuthService#validate} 在内存会话未命中时回退到本接口，
 * 使 API Token 与原有 Bearer 会话并存——Session 用于浏览器后台，Token 用于脚本/自动化。
 */
public interface ApiTokenVerifier {

    /**
     * 校验 API Token 明文。
     *
     * @param rawToken 请求头携带的原始 Token（明文）
     * @return 命中的 Token 所属用户身份；无效（不存在/已撤销/已过期/用户被禁用）返回 null
     */
    Resolved verify(String rawToken);

    /**
     * Token 解析结果。
     *
     * @param username  所属用户名
     * @param role      所属用户角色（权限以 Token 所属用户角色为准）
     * @param tokenName Token 名称（审计用）
     * @param mustChangePassword 所属用户是否待强制改密（Token 鉴权同样拦截）
     */
    record Resolved(String username, String role, String tokenName,
                    boolean mustChangePassword) {
    }
}