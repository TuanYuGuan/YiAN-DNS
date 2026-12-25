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

import com.example.dns.proxy.concurrent.CapacityForecast;
import com.example.dns.proxy.concurrent.PredictiveCapacityCalculator;
import com.example.dns.proxy.concurrent.PredictiveVirtualThreadGuard;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 预测闸门常量校准（v1.0.4-Beta1 实测 / v1.1.0-Beta1 固化）后的回归断言：
 * 许可上限、防抖死区、洪峰快速拒绝、拉格朗日 safety 公式边界、装配常量与 Javadoc 一致。
 */
class PredictiveVirtualThreadGuardCalibrationTest {

    private static final double DELTA = 1e-6;

    /** 轮询等待活跃虚拟线程归零（任务异步结束）。 */
    private static void awaitActiveZero(PredictiveVirtualThreadGuard guard) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
        while (guard.activeVirtualThreads() > 0 && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertEquals(0, guard.activeVirtualThreads(), "任务结束后活跃虚拟线程应回落到 0");
    }

    @Test
    void permitCapRejectsAtLimitThenRecoversAfterRelease() throws Exception {
        CountDownLatch block = new CountDownLatch(1);
        Runnable blocking = () -> {
            try {
                block.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        };
        // minPermits = maxVirtualThreads：稳态采样不会缩容，隔离采样线程对断言的干扰。
        try (PredictiveVirtualThreadGuard guard = new PredictiveVirtualThreadGuard(
                3, 3, 16.0, 3, 3, 1, () -> 0)) {
            guard.executeTask(blocking);
            guard.executeTask(blocking);
            guard.executeTask(blocking);
            assertEquals(0, guard.availablePermits(), "三个许可应被占满");
            assertEquals(3, guard.activeVirtualThreads());

            // 上限断言：第 4 个任务在创建虚拟线程之前被拒绝。
            assertThrows(RejectedExecutionException.class, () -> guard.executeTask(blocking),
                    "达上限后必须 tryAcquire 失败并抛出拒绝");
            assertEquals(1, guard.rejectedTasks(), "拒绝计数应为 1");
            assertEquals(3, guard.activeVirtualThreads(), "被拒绝任务不得创建虚拟线程");
            assertEquals(3, guard.admittedTasks(), "准入计数不因拒绝而增加");

            block.countDown();
            awaitActiveZero(guard);
            assertEquals(3, guard.availablePermits(), "finally 归还后许可应完全恢复");

            CountDownLatch quick = new CountDownLatch(1);
            guard.executeTask(quick::countDown);
            assertTrue(quick.await(2, TimeUnit.SECONDS), "许可恢复后应能重新准入");
            awaitActiveZero(guard);
        }
    }

    @Test
    void stormRejectionNeverStartsVirtualThread() throws Exception {
        CountDownLatch block = new CountDownLatch(1);
        Runnable blocking = () -> {
            try {
                block.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        };
        try (PredictiveVirtualThreadGuard guard = new PredictiveVirtualThreadGuard(
                2, 2, 16.0, 2, 2, 1, () -> 0)) {
            guard.executeTask(blocking);
            guard.executeTask(blocking);

            // 洪峰：10 连发超限提交。
            for (int i = 0; i < 10; i++) {
                assertThrows(RejectedExecutionException.class, () -> guard.executeTask(blocking));
            }
            assertEquals(10, guard.rejectedTasks(), "拒绝计数应逐条递增到 10");
            assertEquals(2, guard.admittedTasks(), "准入计数保持为占满的 2");
            assertEquals(2, guard.activeVirtualThreads(), "拒绝路径不得新建虚拟线程");

            block.countDown();
            awaitActiveZero(guard);
            assertEquals(2, guard.availablePermits(), "占满任务结束后许可恢复");
        }
    }

    @Test
    void deadBandAbsorbsPermitJitterUnderStableSampling() throws Exception {
        try (PredictiveVirtualThreadGuard guard = new PredictiveVirtualThreadGuard(
                1000, 500, 16.0, 50, 1, 1, () -> 0)) {
            // 关闭采样器，排除后台采样对许可的并发修改，仅验证死区本身。
            guard.close();
            assertEquals(50, guard.availablePermits());

            PredictiveCapacityCalculator calculator =
                    new PredictiveCapacityCalculator(1000, 500, 16.0, 1);
            CapacityForecast steady = calculator.update(50, System.currentTimeMillis());
            assertEquals(50, steady.targetPermits(), "稳态预测目标应为 50");

            Method rebalance = PredictiveVirtualThreadGuard.class
                    .getDeclaredMethod("rebalancePermits", CapacityForecast.class);
            rebalance.setAccessible(true);
            Field lastApplied = PredictiveVirtualThreadGuard.class
                    .getDeclaredField("lastAppliedTarget");
            lastApplied.setAccessible(true);

            rebalance.invoke(guard, steady);
            assertEquals(50, lastApplied.getInt(guard), "首次目标应被应用");
            assertEquals(50, guard.availablePermits());

            // 构造尾差目标：load=50.3 → EMA=50.09, v=0.09 → predict=50.09+0.45=50.54 → ceil=51，
            // 与上次应用值 50 相差 1，处于死区 |Δ| <= deadBand 内，不得触发 release/shrink。
            CapacityForecast jitter = calculator.update(50.3, System.currentTimeMillis());
            assertEquals(51, jitter.targetPermits(), "尾差目标应为 51");
            rebalance.invoke(guard, jitter);
            assertEquals(50, lastApplied.getInt(guard), "死区内不得更新已应用目标");
            assertEquals(50, guard.availablePermits(), "死区内许可保持不变，稳态调整次数为 0");
        }
    }

    @Test
    void safetyThresholdMatchesLagrangeFormulaAtJerkCeiling() {
        // jerk 冲顶：序列 [0,1000,0,1000,...] 产生 |jerk| >> 16，被 maxJerkLimit 截断。
        double[] storm = {0, 1000, 0, 1000, 0, 1000, 0, 1000, 0, 1000};

        PredictiveCapacityCalculator normal =
                new PredictiveCapacityCalculator(5000, 1000, 16.0, 1);
        CapacityForecast last = null;
        for (int i = 0; i < storm.length; i++) {
            last = normal.update(storm[i], 1_700_000_000_000L + i * 1000L);
        }
        assertEquals(16.0, last.effectiveMaxJerk(), DELTA, "M 必须被 MAX_JERK_LIMIT=16 截断");
        double expectedBound = (16.0 / 6.0) * 125.0;
        assertEquals(expectedBound, last.lagrangeErrorBound(), DELTA,
                "R_bound 必须等于 (M/6)*125");
        assertEquals(Math.max(5000 - expectedBound, 1000), last.safetyThreshold(), DELTA,
                "safety 必须等于 max(MAX_VIRTUAL_THREADS - R_bound, MIN_SAFETY_THRESHOLD)");
        assertEquals(4666, last.safetyPermitLimit(), "floor(5000 - 333.333) = 4666");

        // 兜底分支：R_bound 超过上限时 safety 不得低于 minSafetyThreshold。
        PredictiveCapacityCalculator floor =
                new PredictiveCapacityCalculator(100, 40, 16.0, 10);
        CapacityForecast floored = null;
        for (int i = 0; i < storm.length; i++) {
            floored = floor.update(storm[i], 1_700_000_000_000L + i * 1000L);
        }
        assertEquals(16.0, floored.effectiveMaxJerk(), DELTA);
        assertEquals(Math.max(100 - expectedBound, 40), floored.safetyThreshold(), DELTA,
                "R_bound=333 > 100 时必须由 minSafetyThreshold 兜底");
        assertEquals(40, floored.safetyPermitLimit());
        assertNotEquals(0, floored.safetyPermitLimit(), "公式行为不得退化为 0");
    }

    @Test
    void gatewayConstantsMatchCalibrationJavadoc() {
        // 防手改：数值必须与 DnsGatewayApplication 中 PREDICTIVE_* 的 Javadoc 校准记录一致。
        assertEquals(5_000, DnsGatewayApplication.PREDICTIVE_MAX_VIRTUAL_THREADS,
                "MAX_VIRTUAL_THREADS 校准结论为维持 5000（r 不可辨识，M_peak 仅占 0.8*Xmx 的 10.8%）");
        assertEquals(1_000, DnsGatewayApplication.PREDICTIVE_MIN_SAFETY_THRESHOLD);
        assertEquals(16.0, DnsGatewayApplication.PREDICTIVE_MAX_JERK_LIMIT, DELTA);
        assertEquals(1_000, DnsGatewayApplication.PREDICTIVE_MIN_PERMITS);
        assertEquals(1, DnsGatewayApplication.PREDICTIVE_DEAD_BAND);
    }

    @Test
    void releaseCodenameCoversBeta2Line() {
        // 版本口径：1.1.0-Beta1 落在 1.0.0→1.2.20 代号区间，横幅代号必须仍为 Marhaba。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.0-Beta1"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.0-Beta1"));
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.0-Beta2"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.0-Beta2"));
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.0-Beta3"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.0-Beta3"));
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.0-RC1"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.0-RC1"));
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.0-RC2"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.0-RC2"));
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.0-RC3"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.0-RC3"));
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.0-RC4"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.0-RC4"));
        // 正式版（无预发布后缀）同样落在代号区间内：v1.1.0 Marhaba 发布口径断言。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.0"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.0"));
        // v1.1.5-Beta1（MLP 预测引擎 + labelMax 自适应校准 + 流量看板轮）发布口径断言。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.5-Beta1"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.5-Beta1"));
        // v1.1.5-Beta2（规则与数据三子模块 + API-Server 1.0.5 联动轮）发布口径断言。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.5-Beta2"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.5-Beta2"));
        // v1.1.5（AI 置信度回显修复 + 前端五色标签轮）发布口径断言。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.5"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.5"));
        // 主干开发版本（1.2.0-SNAPSHOT）与 LTS 维护线（1.1.5-LTS.x）代号覆盖断言；
        // 区间判定取首个 '-' 前的 core，SNAPSHOT/LTS 后缀均不影响代号判定。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.2.0-SNAPSHOT"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.2.0-SNAPSHOT"));
        // v1.2.0-Beta.2（C2/隧道/黑洞硬规则移除轮）发布口径断言——历史版本串（12-13 起同版本多轮覆盖）。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.2.0-Beta.2"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.2.0-Beta.2"));
        // v1.2.0-Beta.3（多用户/RBAC/Token + 密码哈希迁移 + 强制改密 + 细粒度资源权限轮）
        // 发布口径断言——历史版本串（12-17 起同版本多轮覆盖）。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.2.0-Beta.3"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.2.0-Beta.3"));
        // v1.2.0-Beta.5（等保 P0 七阻塞项修复轮：ACL/XFP/审计链/双人审批/DDNS Basic）
        // 发布口径断言——历史版本串（12-19 起同版本多轮覆盖）。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.2.0-Beta.5"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.2.0-Beta.5"));
        // v1.2.0-Beta.11（等保 P1 阶段 18 轮全量固化：H1-H8 修复/P1-2~P1-16 全清单）
        // 发布口径断言——历史版本串（12-21 起同版本多轮覆盖）。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.2.0-Beta.11"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.2.0-Beta.11"));
        // v1.2.0-Beta.12（PSK 掩码 Bug 修复 + Token 式交互轮）
        // 发布口径断言——历史版本串（12-21 起由 RC.1 接续主干）。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.2.0-Beta.12"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.2.0-Beta.12"));
        // v1.2.0-RC.1（候选版收口轮：401 首屏报错 + 首次改密误报修复固化）
        // 发布口径断言——历史版本串。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.2.0-RC.1"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.2.0-RC.1"));
        // v1.2.0-RC.2（遥测默认开启 + 首次告知 + 一键关闭即停传）
        // 发布口径断言——当前主干版本串。
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.2.0-RC.2"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.2.0-RC.2"));
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.1.5-LTS.0"));
        assertEquals("Your name lit up my world.",
                DnsGatewayApplication.releaseTagline("1.1.5-LTS.0"));
        assertEquals("Marhaba", DnsGatewayApplication.releaseCodename("1.0.4-Beta1"));
    }
}