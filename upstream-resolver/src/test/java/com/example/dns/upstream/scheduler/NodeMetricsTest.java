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

package com.example.dns.upstream.scheduler;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link NodeMetrics} 的单元测试：连续健康占比 {@code h_i} 的分子/分母语义、
 * 环形窗口淘汰、旧布尔连续健康判定的边界跳变，以及 EMA / 导数 / σ 的递推正确性。
 */
public class NodeMetricsTest {

    private static final double DELTA = 1e-12;

    // Test scenario: 新建节点未记录任何周期，健康占比为 0 且不满足连续健康
    @Test
    void 初始健康占比为零() {
        NodeMetrics metrics = new NodeMetrics("1.1.1.1:53");

        assertEquals("1.1.1.1:53", metrics.nodeId());
        assertEquals(0.3, metrics.emaAlpha(), DELTA);
        assertEquals(5, metrics.sigmaWindowSize());
        assertEquals(10, metrics.integralWindowSize());
        assertEquals(0.0, metrics.healthRatio(), DELTA);
        assertFalse(metrics.consecutivelyHealthy());
        assertEquals(0, metrics.snapshot().healthyCount());
    }

    // Test scenario: 窗口未填满时分母固定为窗口容量 N，空槽位按不健康计入
    @Test
    void 窗口未填满时分母仍为窗口容量() {
        NodeMetrics metrics = new NodeMetrics("node", 0.3, 5, 4);

        metrics.recordHealth(true);
        metrics.recordHealth(true);

        assertEquals(0.5, metrics.healthRatio(), DELTA);
        assertEquals(2, metrics.snapshot().healthFilled());
        assertFalse(metrics.consecutivelyHealthy(), "未填满不应判定为连续健康");
    }

    // Test scenario: 窗口填满且全部健康时占比为 1，旧布尔判定同时为真
    @Test
    void 填满全健康时占比为一且连续健康为真() {
        NodeMetrics metrics = new NodeMetrics("node", 0.3, 5, 3);

        for (int i = 0; i < 3; i++) {
            metrics.recordHealth(true);
        }

        assertEquals(1.0, metrics.healthRatio(), DELTA);
        assertTrue(metrics.consecutivelyHealthy());
        assertEquals(3, metrics.snapshot().healthyCount());
        assertEquals(3, metrics.snapshot().healthFilled());
    }

    // Test scenario: 一次不健康使旧布尔判定立即跳变，但连续占比仅平滑下降到 0.9
    @Test
    void 一次不健康打断连续健康但占比平滑下降() {
        NodeMetrics metrics = new NodeMetrics("node", 0.3, 5, 10);
        for (int i = 0; i < 10; i++) {
            metrics.recordHealth(true);
        }
        assertTrue(metrics.consecutivelyHealthy());

        metrics.recordHealth(false);

        assertEquals(0.9, metrics.healthRatio(), 1e-12);
        assertFalse(metrics.consecutivelyHealthy(), "旧布尔判定在边界处直接跳变为 false");
        assertEquals(1.1, IntegralHealthBonus.bonus(metrics.healthRatio()), DELTA,
                "连续加成在边界处仍为 1.1，不随布尔判定跳变到 1.0");
        assertEquals(1.0, IntegralHealthBonus.legacyStepBonus(metrics.consecutivelyHealthy()), DELTA,
                "旧阶跃字段在边界处直接回落到 1.0");
    }

    // Test scenario: 环形窗口写满后新样本淘汰最旧样本，健康计数同步递减
    @Test
    void 环形窗口淘汰最旧样本并同步计数() {
        NodeMetrics metrics = new NodeMetrics("node", 0.3, 5, 4);

        metrics.recordHealth(true);
        metrics.recordHealth(false);
        metrics.recordHealth(true);
        metrics.recordHealth(false);
        assertEquals(0.5, metrics.healthRatio(), DELTA);

        metrics.recordHealth(false);

        assertEquals(0.25, metrics.healthRatio(), DELTA);
        assertEquals(1, metrics.snapshot().healthyCount());
        assertEquals(4, metrics.snapshot().healthFilled(), "填满后已填槽位数恒定等于窗口容量");
        assertTrue(metrics.healthRatio() < 0.5, "淘汰健康样本后占比必须下降");
    }

    // Test scenario: 任意混合健康序列下，占比恒定落在 [0, 1] 闭区间
    @Test
    void 任意健康序列下占比恒在闭区间内() {
        NodeMetrics metrics = new NodeMetrics("node", 0.3, 5, 7);

        for (int i = 0; i < 50; i++) {
            metrics.recordHealth(i % 3 != 0);
            double ratio = metrics.healthRatio();
            assertTrue(ratio >= 0.0 && ratio <= 1.0, "占比越界: " + ratio);
        }
    }

    // Test scenario: reset 清空健康窗口与全部时序状态，节点标识与参数保持不变
    @Test
    void 复位清空健康窗口与时序状态() {
        NodeMetrics metrics = new NodeMetrics("node");
        metrics.recordSample(120.0);
        for (int i = 0; i < 10; i++) {
            metrics.recordHealth(true);
        }
        assertEquals(1.0, metrics.healthRatio(), DELTA);

        metrics.reset();

        assertEquals(0.0, metrics.healthRatio(), DELTA);
        assertEquals(0.0, metrics.mu(), DELTA);
        assertEquals(0L, metrics.sampleCount());
        assertFalse(metrics.consecutivelyHealthy());
        assertEquals("node", metrics.nodeId());
    }

    // Test scenario: RTT 打点只更新时序指标，不影响健康窗口占比
    @Test
    void RTT样本不影响健康窗口() {
        NodeMetrics metrics = new NodeMetrics("node");

        metrics.recordHealth(true);
        metrics.recordSample(88.0);

        assertEquals(0.1, metrics.healthRatio(), DELTA);
        assertEquals(88.0, metrics.mu(), DELTA);
        assertEquals(1L, metrics.sampleCount());
    }

    // Test scenario: EMA(α=0.5) 与一阶/二阶导按公式递推，首个样本初始化 μ 与历史值
    @Test
    void EMA与一二阶导按公式递推() {
        NodeMetrics metrics = new NodeMetrics("node", 0.5, 3, 10);

        metrics.recordSample(100.0);
        assertEquals(100.0, metrics.mu(), DELTA);
        assertEquals(0.0, metrics.firstDerivative(), DELTA);
        assertEquals(0.0, metrics.secondDerivative(), DELTA);
        assertEquals(0.0, metrics.sigma(), DELTA, "单样本时标准差为 0");

        metrics.recordSample(200.0);
        assertEquals(150.0, metrics.mu(), DELTA);
        assertEquals(50.0, metrics.firstDerivative(), DELTA);
        assertEquals(50.0, metrics.secondDerivative(), DELTA);
        assertEquals(2L, metrics.sampleCount());
    }

    // Test scenario: σ 使用分母 n-1 的样本标准差，且只统计已填样本
    @Test
    void 标准差为已填样本的样本标准差() {
        NodeMetrics metrics = new NodeMetrics("node", 1.0, 5, 10);

        metrics.recordSample(100.0);
        metrics.recordSample(200.0);
        metrics.recordSample(300.0);

        assertEquals(100.0, metrics.sigma(), 1e-9);
    }

    // Test scenario: 构造参数逐项校验（空标识、α 越界、σ 窗口过小、积分窗口过小）
    @Test
    void 构造参数校验() {
        assertThrows(IllegalArgumentException.class, () -> new NodeMetrics(" "));
        assertThrows(IllegalArgumentException.class, () -> new NodeMetrics(null));
        assertThrows(IllegalArgumentException.class, () -> new NodeMetrics("n", 0.0, 5, 10));
        assertThrows(IllegalArgumentException.class, () -> new NodeMetrics("n", 1.5, 5, 10));
        assertThrows(IllegalArgumentException.class, () -> new NodeMetrics("n", 0.3, 1, 10));
        assertThrows(IllegalArgumentException.class, () -> new NodeMetrics("n", 0.3, 5, 0));
    }

    // Test scenario: 非正、非有限的 RTT 样本一律拒绝，不污染 EMA
    @Test
    void 非法RTT样本被拒绝() {
        NodeMetrics metrics = new NodeMetrics("n");

        assertThrows(IllegalArgumentException.class, () -> metrics.recordSample(0.0));
        assertThrows(IllegalArgumentException.class, () -> metrics.recordSample(-5.0));
        assertThrows(IllegalArgumentException.class, () -> metrics.recordSample(Double.NaN));
        assertThrows(IllegalArgumentException.class, () -> metrics.recordSample(Double.POSITIVE_INFINITY));
        assertEquals(0L, metrics.sampleCount(), "非法样本不得写入状态");
    }

    // Test scenario: 快照数组为防御性拷贝，外部修改不影响内部健康窗口与占比
    @Test
    void 快照数组做防御性拷贝() {
        NodeMetrics metrics = new NodeMetrics("node", 0.3, 3, 3);
        metrics.recordHealth(true);

        boolean[] window = metrics.snapshot().healthWindow();
        window[0] = false;

        assertEquals(1, metrics.snapshot().healthyCount());
        assertEquals(1.0 / 3.0, metrics.healthRatio(), 1e-12);
        assertTrue(metrics.snapshot().healthWindow()[0], "外部写入不得穿透到内部状态");
    }

    // Test scenario: 小窗口（N=1）下占比只在 0 与 1 之间切换，与旧布尔判定同步
    @Test
    void 单槽窗口占比与布尔判定同步() {
        NodeMetrics metrics = new NodeMetrics("node", 0.3, 2, 1);

        metrics.recordHealth(false);
        assertEquals(0.0, metrics.healthRatio(), DELTA);
        assertFalse(metrics.consecutivelyHealthy());

        metrics.recordHealth(true);
        assertEquals(1.0, metrics.healthRatio(), DELTA);
        assertTrue(metrics.consecutivelyHealthy());

        metrics.recordHealth(false);
        assertEquals(0.0, metrics.healthRatio(), DELTA);
        assertFalse(metrics.consecutivelyHealthy());
    }
}