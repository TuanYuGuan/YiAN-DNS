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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 登录频控拦截器单元测试：
 * <ol>
 *   <li>历史策略（accountDimension=false）：5 次/60 秒按 IP 限流，第 6 次拦截；</li>
 *   <li>窗口滚动后自动放行（惰性重置）；</li>
 *   <li>回环地址 IP 维度豁免、内网放宽 10 倍；</li>
 *   <li>登录成功清除失败计数；</li>
 *   <li>等保二级策略（accountDimension=true）：(username, ip) 连续失败 5 次锁定 5 分钟，
 *       Retry-After=300，同 IP 其他账号不受影响、同账号其他 IP 不受影响；</li>
 *   <li>账号维度对内网/回环不豁免（等保要求），锁定到期后计数清零重新统计。</li>
 * </ol>
 */
class LoginRateLimiterTest {

    private static final String EXTERNAL_IP = "203.0.113.7";
    private static final String INTERNAL_IP = "10.20.30.40";
    private static final String LOOPBACK = "127.0.0.1";
    private static final String ALICE = "alice";
    private static final String BOB = "bob";

    // ===== 历史策略（关闭合规）：行为必须完全不变 =====

    @Test
    @DisplayName("历史策略：同 IP 连续失败 5 次后第 6 次被拦截，Retry-After=60")
    void sixthAttemptAfterFiveFailuresIsBlocked() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 60_000L, false);
        for (int i = 0; i < LoginRateLimiter.DEFAULT_MAX_FAILURES; i++) {
            assertTrue(limiter.tryAcquire(EXTERNAL_IP),
                    "前 5 次失败期间必须放行（第 " + (i + 1) + " 次）");
            limiter.recordFailure(EXTERNAL_IP);
        }
        assertFalse(limiter.tryAcquire(EXTERNAL_IP),
                "第 6 次请求必须被拦截（5 次失败已达到阈值）");
        assertEquals(60L, limiter.retryAfterSeconds());
        assertEquals(1, limiter.trackedIpCount());
        assertEquals(0, limiter.trackedAccountCount(), "历史策略不得产生账号桶");
    }

    @Test
    @DisplayName("历史策略：窗口滚动后自动放行（惰性重置，无需重启）")
    void windowExpiryReleasesBlock() throws InterruptedException {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 1_000L, false);
        for (int i = 0; i < 5; i++) {
            limiter.recordFailure(EXTERNAL_IP);
        }
        assertFalse(limiter.tryAcquire(EXTERNAL_IP));
        Thread.sleep(1_100L);
        assertTrue(limiter.tryAcquire(EXTERNAL_IP), "窗口过期后必须放行");
    }

    @Test
    @DisplayName("历史策略：回环地址完全豁免（防运维本机调试自锁）")
    void loopbackIsAlwaysExempt() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 60_000L, true);
        for (int i = 0; i < 100; i++) {
            limiter.recordFailure(LOOPBACK);
            limiter.recordFailure("::1");
            assertTrue(limiter.tryAcquire(LOOPBACK), "IPv4 回环必须永远放行");
            assertTrue(limiter.tryAcquire("::1"), "IPv6 回环必须永远放行");
        }
        assertEquals(0, limiter.trackedIpCount(), "豁免路径不得创建计数桶");
    }

    @Test
    @DisplayName("历史策略：内网地址阈值放宽 10 倍但仍保留硬上限")
    void internalAddressUsesRelaxedThreshold() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 60_000L, true);
        int relaxedLimit = 5 * 10;
        for (int i = 0; i < relaxedLimit; i++) {
            assertTrue(limiter.tryAcquire(INTERNAL_IP),
                    "内网 IP 放宽阈值内必须放行（失败 " + (i + 1) + " 次）");
            limiter.recordFailure(INTERNAL_IP);
        }
        assertFalse(limiter.tryAcquire(INTERNAL_IP),
                "内网 IP 达到放宽阈值（" + relaxedLimit + " 次）后同样必须拦截");
    }

    @Test
    @DisplayName("历史策略：登录成功清除失败计数，偶尔输错不被历史拖累")
    void recordSuccessClearsFailureCount() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 60_000L, false);
        for (int i = 0; i < 4; i++) {
            limiter.recordFailure(EXTERNAL_IP);
        }
        limiter.recordSuccess(EXTERNAL_IP);
        assertTrue(limiter.tryAcquire(EXTERNAL_IP), "成功后计数必须清零");
        for (int i = 0; i < 5; i++) {
            limiter.recordFailure(EXTERNAL_IP);
        }
        assertFalse(limiter.tryAcquire(EXTERNAL_IP), "清零后再满 5 次仍必须拦截");
    }

    @Test
    @DisplayName("历史策略：不同 IP 相互独立，单 IP 被封不影响其他客户端")
    void failuresAreTrackedPerIp() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 60_000L, false);
        for (int i = 0; i < 5; i++) {
            limiter.recordFailure(EXTERNAL_IP);
        }
        assertFalse(limiter.tryAcquire(EXTERNAL_IP));
        assertTrue(limiter.tryAcquire("198.51.100.99"), "其他 IP 不受影响");
        assertTrue(limiter.tryAcquire("198.51.100.100"), "其他 IP 不受影响");
    }

    // ===== 等保二级策略（开启合规）：账号维度 =====

    @Test
    @DisplayName("等保策略：(username,ip) 连续失败 5 次锁定，第 6 次 429 且 Retry-After=300")
    void accountDimensionLocksAfterFiveFailures() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, LoginRateLimiter.COMPLIANCE_WINDOW_MS,
                true, true);
        // 回环 IP 使 IP 维度豁免，单独验证账号维度
        for (int i = 0; i < 5; i++) {
            assertTrue(limiter.tryAcquire(ALICE, LOOPBACK),
                    "锁定前第 " + (i + 1) + " 次必须放行");
            limiter.recordFailure(ALICE, LOOPBACK);
        }
        assertFalse(limiter.tryAcquire(ALICE, LOOPBACK), "第 6 次必须被账号维度锁定");
        assertEquals(300L, limiter.retryAfterSeconds());
        assertEquals(1, limiter.trackedAccountCount());
    }

    @Test
    @DisplayName("等保策略：账号锁定按 (username,ip) 隔离，同 IP 其他账号/同账号其他 IP 不受影响")
    void accountLockIsPerUsernameAndIp() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 300_000L, true, true);
        for (int i = 0; i < 5; i++) {
            limiter.recordFailure(ALICE, LOOPBACK);
        }
        assertFalse(limiter.tryAcquire(ALICE, LOOPBACK), "被攻击账号必须锁定");
        assertTrue(limiter.tryAcquire(BOB, LOOPBACK), "同 IP 的其他账号不得被误锁");
        assertTrue(limiter.tryAcquire(ALICE, "198.51.100.9"),
                "同账号在其他 IP 上不得被跨 IP 误锁（NAT 友好）");
    }

    @Test
    @DisplayName("等保策略：账号维度不豁免内网（内网横向爆破仍受 5 次锁定）")
    void accountDimensionIsStrictForInternalIp() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 300_000L, true, true);
        for (int i = 0; i < 5; i++) {
            assertTrue(limiter.tryAcquire(ALICE, INTERNAL_IP));
            limiter.recordFailure(ALICE, INTERNAL_IP);
        }
        assertFalse(limiter.tryAcquire(ALICE, INTERNAL_IP),
                "账号维度必须严格，不受 IP 维度内网放宽影响");
    }

    @Test
    @DisplayName("等保策略：锁定到期后计数清零，重新开始统计")
    void accountLockExpiresAfterWindow() throws InterruptedException {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 1_000L, true, true);
        for (int i = 0; i < 5; i++) {
            limiter.recordFailure(ALICE, LOOPBACK);
        }
        assertFalse(limiter.tryAcquire(ALICE, LOOPBACK));
        Thread.sleep(1_100L);
        assertTrue(limiter.tryAcquire(ALICE, LOOPBACK), "锁定到期后必须放行");
        // 重新累计 5 次仍会再次锁定
        for (int i = 0; i < 5; i++) {
            limiter.recordFailure(ALICE, LOOPBACK);
        }
        assertFalse(limiter.tryAcquire(ALICE, LOOPBACK), "重新统计后满 5 次仍必须锁定");
    }

    @Test
    @DisplayName("等保策略：登录成功清除账号维度计数")
    void successClearsAccountBucket() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 300_000L, true, true);
        for (int i = 0; i < 4; i++) {
            limiter.recordFailure(ALICE, LOOPBACK);
        }
        limiter.recordSuccess(ALICE, LOOPBACK);
        assertEquals(0, limiter.trackedAccountCount(), "成功后账号桶必须清零");
        for (int i = 0; i < 4; i++) {
            limiter.recordFailure(ALICE, LOOPBACK);
        }
        assertTrue(limiter.tryAcquire(ALICE, LOOPBACK), "4 次失败不得锁定");
    }

    @Test
    @DisplayName("关闭账号维度：即使传 username 也不产生账号桶（完全回归历史行为）")
    void accountDimensionDisabledKeepsLegacy() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 60_000L, true, false);
        for (int i = 0; i < 5; i++) {
            limiter.recordFailure(ALICE, LOOPBACK);
        }
        assertTrue(limiter.tryAcquire(ALICE, LOOPBACK), "关闭时不得启用账号维度锁定");
        assertEquals(0, limiter.trackedAccountCount());
        assertFalse(limiter.accountDimensionEnabled());
    }
}