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

package com.example.dns.proxy;

import com.example.dns.metrics.InMemoryMetricsRegistry;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 连接准入闸门（Slowloris/连接耗尽防御）单元测试：
 * 单 IP 限额、全局分级熔断（软限→降级→硬顶）、IPv6 /64 前缀聚合、
 * release 精确清理（空桶防内存泄漏红线）、指标埋点、拒绝 WARN 按秒节流。
 */
class ConnectionGuardTest {

    @Test
    void 单IP超过50连接被拒绝且其他IP不受影响() {
        ConnectionGuard guard = new ConnectionGuard(new InMemoryMetricsRegistry());

        for (int i = 0; i < ConnectionGuard.DEFAULT_MAX_CONNECTIONS_PER_IP; i++) {
            assertTrue(guard.tryAccept("203.0.113.1", "DoT"),
                    "第 " + (i + 1) + " 条连接在限额内必须准入");
        }
        assertFalse(guard.tryAccept("203.0.113.1", "DoT"),
                "单 IP 超过 50 条必须拒绝");
        assertTrue(guard.tryAccept("203.0.113.2", "DoT"),
                "其他 IP 不受单 IP 限额影响");
        assertEquals(ConnectionGuard.DEFAULT_MAX_CONNECTIONS_PER_IP + 1, guard.globalActive());
        assertEquals(ConnectionGuard.DEFAULT_MAX_CONNECTIONS_PER_IP, guard.ipActive("203.0.113.1"));
    }

    /**
     * Test scenario: 全局分级熔断（MiMO IPv6 轮换击穿修复）——
     * 软限内正常规则；软限与硬顶之间进入降级模式（桶 ≤5 的疑似正常用户继续放行，
     * 桶 &gt;5 的高频复用者/攻击源拒绝）；超过硬顶无条件拒绝（最终防线）。
     * 语义说明：分级熔断取代旧"全局超限一刀切熔断"——后者会被 IPv6 前缀轮换
     * 打满后把所有正常用户 fail-closed 拒绝（拒绝服务）。
     */
    @Test
    void 全局熔断分级降级防误伤正常用户() {
        ConnectionGuard guard = new ConnectionGuard(50, 10, 20, 5, null);

        // 软限内（global ≤ 10）：正常规则，10 个不同 IP 各 1 条全部放行
        for (int i = 0; i < 10; i++) {
            assertTrue(guard.tryAccept("203.0.113." + i, "TCP"),
                    "软限内的连接必须按正常规则准入");
        }
        // 软限(10) < global(11) ≤ 硬顶(20)：降级模式——新用户桶 =0 ≤5 继续放行
        assertTrue(guard.tryAccept("198.51.100.1", "TCP"),
                "降级模式下桶计数 ≤5 的疑似正常用户必须放行（防 fail-closed 误伤）");

        // 降级模式下同一桶持续建连到 6 条：桶 >5 即拒绝（高频复用者/攻击源）
        String heavy = "198.51.100.9";
        for (int i = 0; i < 5; i++) {
            assertTrue(guard.tryAccept(heavy, "TCP"),
                    "降级模式下桶内第 " + (i + 1) + " 条（≤5）必须放行");
        }
        assertFalse(guard.tryAccept(heavy, "TCP"),
                "降级模式下单桶超过 5 必须拒绝");

        // 继续放行桶小用户直到硬顶（当前 global=16，再放 4 个到 20）
        for (int i = 0; i < 4; i++) {
            assertTrue(guard.tryAccept("192.0.2." + i, "TCP"),
                    "硬顶之内桶小的用户必须继续放行");
        }
        assertFalse(guard.tryAccept("192.0.2.99", "TCP"),
                "超过硬顶 20 必须无条件拒绝（最终防线）");
        assertEquals(20, guard.globalActive(), "被拒绝的连接不得计入活跃数");
    }

    @Test
    void release精确清理空桶防止内存泄漏() {
        ConnectionGuard guard = new ConnectionGuard(new InMemoryMetricsRegistry());
        for (int i = 0; i < ConnectionGuard.DEFAULT_MAX_CONNECTIONS_PER_IP; i++) {
            guard.tryAccept("203.0.113.9", "DoH");
        }
        assertFalse(guard.tryAccept("203.0.113.9", "DoH"), "限额满必须拒绝");

        // 全部释放：计数归零且桶被精确清理，随后可再次占满（无泄漏残留）
        for (int i = 0; i < ConnectionGuard.DEFAULT_MAX_CONNECTIONS_PER_IP; i++) {
            guard.release("203.0.113.9");
        }
        assertEquals(0, guard.globalActive(), "全部释放后全局活跃数必须归零");
        assertEquals(0, guard.ipActive("203.0.113.9"), "释放后该 IP 活跃数必须归零");
        for (int i = 0; i < ConnectionGuard.DEFAULT_MAX_CONNECTIONS_PER_IP; i++) {
            assertTrue(guard.tryAccept("203.0.113.9", "DoH"),
                    "释放后必须可重新占满（证明空桶已清理、计数精确无泄漏）");
        }
        assertFalse(guard.tryAccept("203.0.113.9", "DoH"));
    }

    @Test
    void slowloris强杀计入独立指标() {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        ConnectionGuard guard = new ConnectionGuard(metrics);

        guard.slowlorisKilled("203.0.113.7", "DoT", "10 秒内未收到完整请求（绝对超时）");
        guard.slowlorisKilled("203.0.113.7", "DoT", "10 秒内未收到完整请求（绝对超时）");

        assertEquals(2L, metrics.getCounterValue("dns.connections.slowloris_killed"),
                "slowloris_killed 必须独立计数");
        assertEquals(0L, metrics.getCounterValue("dns.connections.rejected"),
                "强杀不计入准入拒绝指标");
    }

    @Test
    void 准入拒绝计入rejected指标() {
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();
        ConnectionGuard guard = new ConnectionGuard(1, 100, metrics);

        assertTrue(guard.tryAccept("203.0.113.3", "TCP"));
        assertFalse(guard.tryAccept("203.0.113.3", "TCP"));

        assertEquals(1L, metrics.getCounterValue("dns.connections.rejected"));
    }

    @Test
    void 未知来源IP放行由调用方兜底() {
        ConnectionGuard guard = new ConnectionGuard(new InMemoryMetricsRegistry());

        assertTrue(guard.tryAccept(null, "TCP"));
        assertTrue(guard.tryAccept("", "TCP"));
        assertEquals(0, guard.globalActive(), "未知来源不计入计数（调用方自行兜底）");
    }

    /**
     * Test scenario: IPv6 /64 前缀聚合（MiMO 轮换击穿修复）——同一 /64 网段内的
     * 不同接口标识（不同完整 IP）必须共享同一个前缀桶；不同 /64 独立计数。
     * 攻击场景：100 个同 /64 IP 轮换各建 1 连接 → 修复前全部绕过单 IP 限额。
     */
    @Test
    void IPv6同64前缀聚合为一个桶() {
        ConnectionGuard guard = new ConnectionGuard(3, 1000, 2000, 5, null);
        String base = "2001:db8:abcd:0012::";

        for (int i = 1; i <= 3; i++) {
            assertTrue(guard.tryAccept(base + i, "DoT"),
                    "同 /64 内第 " + i + " 个不同 IPv6 必须共享前缀桶并准入");
        }
        assertFalse(guard.tryAccept(base + "ffff", "DoT"),
                "同 /64 内新接口标识必须命中同一前缀桶被拒绝");
        assertTrue(guard.tryAccept("2001:db8:abcd:0099::1", "DoT"),
                "不同 /64 前缀必须独立计数，不受同段攻击者拖累");
        assertEquals(4, guard.globalActive(), "4 条已准入连接必须计入全局");
        assertEquals(3, guard.ipActive(base + "7777"),
                "前缀桶查询对任意接口标识结果一致（桶 Key 为 /64 前缀）");
    }

    /**
     * Test scenario: IPv4 不回归——完整 IP（/32）独立计数不变；IPv4-mapped 文本
     * 与裸 IPv4 不共享桶；IPv6 聚合逻辑绝不误伤 IPv4 计数。
     */
    @Test
    void IPv4不回归完整IP独立计数() {
        ConnectionGuard guard = new ConnectionGuard(1, 1000, 2000, 5, null);
        assertTrue(guard.tryAccept("203.0.113.1", "TCP"));
        assertFalse(guard.tryAccept("203.0.113.1", "TCP"),
                "IPv4 保持 /32 语义：同 IP 第二条必须拒绝");
        assertTrue(guard.tryAccept("203.0.113.2", "TCP"),
                "相邻 IPv4 不得被 IPv6 聚合逻辑误伤");
        assertTrue(guard.tryAccept("::ffff:203.0.113.1", "TCP"),
                "IPv4-mapped 文本与裸 IPv4 走不同 Key，不得相互挤兑");
    }

    /**
     * Test scenario: IPv6 /64 桶的 release 配对精确（与 tryAccept 同源 Key 归一化）——
     * 前缀桶内任一接口标识断开都能正确递减共享桶，归零后桶清理、可重新接入。
     */
    @Test
    void IPv6前缀桶释放配对精确() {
        ConnectionGuard guard = new ConnectionGuard(2, 1000, 2000, 5, null);
        String base = "2001:db8:abcd:0042::";
        assertTrue(guard.tryAccept(base + "1", "DoT"));
        assertTrue(guard.tryAccept(base + "2", "DoT"));
        assertFalse(guard.tryAccept(base + "3", "DoT"), "前缀桶满（2）必须拒绝");

        guard.release(base + "1");
        assertEquals(1, guard.ipActive(base + "8888"), "任一接口标识释放后前缀桶必须递减");
        assertTrue(guard.tryAccept(base + "3", "DoT"), "释放后必须可重新接入");
    }

    /**
     * Test scenario: 拒绝 WARN 全局按秒节流（MiMO 日志风暴面修复）——同一秒内
     * 连续 50 次拒绝最多打印 1 条 WARN，磁盘 I/O 绝不被日志洪峰打爆。
     */
    @Test
    void 拒绝WARN按秒节流防日志风暴() {
        PrintStream originalErr = System.err;
        ByteArrayOutputStream errBuffer = new ByteArrayOutputStream();
        System.setErr(new PrintStream(errBuffer, true, StandardCharsets.UTF_8));
        try {
            ConnectionGuard guard = new ConnectionGuard(1, 1000, 2000, 5, null);
            assertTrue(guard.tryAccept("203.0.113.5", "TCP"));
            for (int i = 0; i < 50; i++) {
                assertFalse(guard.tryAccept("203.0.113.5", "TCP"));
            }
        } finally {
            System.setErr(originalErr);
        }
        long warnLines = errBuffer.toString(StandardCharsets.UTF_8).lines()
                .filter(line -> line.contains("[WARN]"))
                .count();
        assertEquals(1, warnLines, "同一秒内连续 50 次拒绝必须只打 1 条 WARN（全局节流）");
    }
}
