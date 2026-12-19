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
 * 多用户凭据校验端口：{@link AuthService} 通过本接口向多用户体系校验用户名/密码，
 * 从而与具体存储实现（SQLite）解耦；未注入时 {@link AuthService} 退化为
 * 旧单账号模式（向后兼容）。
 */
public interface CredentialVerifier {

    /**
     * 校验用户名/密码。
     *
     * @param username    用户名
     * @param rawPassword 明文密码
     * @return 校验通过的用户信息；失败（用户不存在/密码错/已禁用）返回 null
     */
    Verified verify(String username, String rawPassword);

    /**
     * 校验通过的身份快照。
     *
     * @param username              用户名
     * @param role                  角色名
     * @param passwordChangeRequired 是否需要强制改密
     * @param passwordExpiresAtMs   口令过期基准（epoch 毫秒，登录时快照；0=不参与
     *                              会话复验——合规关闭或迁移前未知）。等保开启时由
     *                              {@link AuthService#validate} 逐请求比对，过期即拒。
     */
    record Verified(String username, String role, boolean passwordChangeRequired,
                    long passwordExpiresAtMs) {

        /** 兼容构造：口令过期基准未知（0 = 不参与会话复验）。 */
        public Verified(String username, String role, boolean passwordChangeRequired) {
            this(username, role, passwordChangeRequired, 0L);
        }
    }
}