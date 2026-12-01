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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 登录频控拦截器单元测试（防暴力破解，等保 2.0 合规修复回归）：
 * <ol>
 *   <li>同一外部 IP 窗口内连续失败 5 次后第 6 次被拦截（429 语义）；</li>
 *   <li>窗口滚动后自动放行（惰性重置）；</li>
 *   <li>回环地址完全豁免（防运维本机自锁）；</li>
 *   <li>内网地址阈值放宽 10 倍（防内网误伤，仍保留硬上限）；</li>
 *   <li>登录成功清除失败计数；不同 IP 相互独立。</li>
 * </ol>
 */
class LoginRateLimiterTest {

    private static final String EXTERNAL_IP = "203.0.113.7";
    private static final String INTERNAL_IP = "10.20.30.40";

    @Test
    @DisplayName("同 IP 连续失败 5 次后第 6 次被拦截（429 语义）")
    void sixthAttemptAfterFiveFailuresIsBlocked() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 60_000L, false);
        for (int i = 0; i < LoginRateLimiter.DEFAULT_MAX_FAILURES; i++) {
            assertTrue(limiter.tryAcquire(EXTERNAL_IP),
                    "前 5 次失败期间必须放行（第 " + (i + 1) + " 次）");
            limiter.recordFailure(EXTERNAL_IP);
        }
        assertFalse(limiter.tryAcquire(EXTERNAL_IP),
                "第 6 次请求必须被拦截（5 次失败已达到阈值）");
        assertEquals(1, limiter.trackedIpCount());
    }

    @Test
    @DisplayName("窗口滚动后自动放行（惰性重置，无需重启）")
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
    @DisplayName("回环地址完全豁免（防运维本机调试自锁）")
    void loopbackIsAlwaysExempt() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 60_000L, true);
        for (int i = 0; i < 100; i++) {
            limiter.recordFailure("127.0.0.1");
            limiter.recordFailure("::1");
            assertTrue(limiter.tryAcquire("127.0.0.1"), "IPv4 回环必须永远放行");
            assertTrue(limiter.tryAcquire("::1"), "IPv6 回环必须永远放行");
        }
        assertEquals(0, limiter.trackedIpCount(), "豁免路径不得创建计数桶");
    }

    @Test
    @DisplayName("内网地址阈值放宽 10 倍但仍保留硬上限")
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
    @DisplayName("登录成功清除失败计数，偶尔输错不被历史拖累")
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
    @DisplayName("不同 IP 相互独立，单 IP 被封不影响其他客户端")
    void failuresAreTrackedPerIp() {
        LoginRateLimiter limiter = new LoginRateLimiter(5, 60_000L, false);
        for (int i = 0; i < 5; i++) {
            limiter.recordFailure(EXTERNAL_IP);
        }
        assertFalse(limiter.tryAcquire(EXTERNAL_IP));
        assertTrue(limiter.tryAcquire("198.51.100.99"), "其他 IP 不受影响");
        assertTrue(limiter.tryAcquire("198.51.100.100"), "其他 IP 不受影响");
    }
}