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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 等保二级会话空闲超时（P0-2 / B5）：
 * <ol>
 *   <li>开关开启：空闲超过阈值后会话自动失效（滑动过期）；</li>
 *   <li>开关开启：在阈值内访问会刷新 lastAccessAt，持续活跃不失效；</li>
 *   <li>开关关闭：空闲再久也不失效，行为与历史版本完全一致。</li>
 * </ol>
 */
class AuthServiceIdleTimeoutTest {

    /**
     * 合规开启场景的多用户凭据桩：P1-H1 起 {@code level2=true} 且无 verifier 时
     * {@link AuthService#login} fail-closed 拒绝登录（单账号回退被封死）；
     * P1-2/H6 起会话携带口令过期快照，桩须给未来基准（等价于刚改密的用户），
     * 否则快照 0/过期会在 validate 被复验拒绝——本测试聚焦会话空闲过期，
     * 须先排除口令有效期维度才能进入会话生命周期验证。
     */
    private static AuthService compliantAuth(String user, String password) {
        AuthService auth = new AuthService(user, password);
        auth.setComplianceProvider(() -> true);
        auth.useCredentialVerifier((u, p) ->
                user.equals(u) && password.equals(p)
                        ? new CredentialVerifier.Verified(u, "SUPER_ADMIN", false,
                        System.currentTimeMillis() + PasswordPolicy.MAX_AGE_MS)
                        : null);
        return auth;
    }

    @Test
    @DisplayName("开启合规：空闲超过阈值会话失效")
    void idleSessionExpiresWhenLevel2Enabled() throws Exception {
        AuthService auth = compliantAuth("admin", "admin");
        auth.setIdleTimeoutMillis(60L);
        AuthService.Session session = auth.login("admin", "admin");
        assertNotNull(session, "登录必须成功");
        assertNotNull(auth.validate(session.token()), "活跃会话必须有效");
        Thread.sleep(90L);
        assertNull(auth.validate(session.token()), "空闲超过阈值后必须失效");
    }

    @Test
    @DisplayName("开启合规：阈值内访问刷新 lastAccessAt（滑动续期）")
    void accessWithinIdleWindowRefreshesSession() throws Exception {
        AuthService auth = compliantAuth("admin", "admin");
        auth.setIdleTimeoutMillis(200L);
        AuthService.Session session = auth.login("admin", "admin");
        assertNotNull(session);
        Thread.sleep(120L);
        assertNotNull(auth.validate(session.token()), "阈值内首次访问有效");
        Thread.sleep(120L);
        assertNotNull(auth.validate(session.token()),
                "距上次访问 120ms < 200ms，滑动续期后仍有效");
        Thread.sleep(260L);
        assertNull(auth.validate(session.token()), "距上次访问 380ms > 200ms 必须失效");
    }

    @Test
    @DisplayName("关闭合规：空闲不失效（完全回归历史行为）")
    void idleSessionNeverExpiresWhenSwitchOff() throws Exception {
        AuthService auth = new AuthService("admin", "admin");
        auth.setComplianceProvider(() -> false);
        auth.setIdleTimeoutMillis(60L);
        AuthService.Session session = auth.login("admin", "admin");
        assertNotNull(session);
        Thread.sleep(120L);
        assertNotNull(auth.validate(session.token()), "关闭开关时空闲超时不得生效");
    }
}