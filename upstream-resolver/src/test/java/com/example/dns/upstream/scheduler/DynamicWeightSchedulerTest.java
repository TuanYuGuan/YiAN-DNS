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

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link DynamicWeightScheduler} 的单元测试：连续积分加成 {@code ln(b_i)} 如何进入 logit、
 * 归一化结构是否保持不变、熔断节点权重归零，以及 Softmax / 量化 / 能量函数的边界行为。
 */
public class DynamicWeightSchedulerTest {

    private static final double DELTA = 1e-12;

    // Test scenario: 两节点 J 完全相同时，Softmax 权重比严格等于连续加成比 b_full / b_half
    @Test
    void 连续加成按比例进入Softmax() {
        NodeMetrics full = nodeWithHealth("full", 10, 10);
        NodeMetrics half = nodeWithHealth("half", 5, 10);

        try (DynamicWeightScheduler scheduler =
                     new DynamicWeightScheduler(List.of(full, half), nodeId -> false)) {
            scheduler.computeAndPublish();
            int[] weights = scheduler.weightsSnapshot();

            double fullBonus = IntegralHealthBonus.bonus(full.healthRatio());
            double halfBonus = IntegralHealthBonus.bonus(half.healthRatio());

            assertEquals(1.0, full.healthRatio(), DELTA);
            assertEquals(0.5, half.healthRatio(), DELTA);
            assertTrue(weights[0] > 0 && weights[1] > 0, "两个健康节点都应有权重");
            assertEquals(100, weights[0] + weights[1], "量化后权重之和应为满量程");
            assertEquals(fullBonus / halfBonus, (double) weights[0] / weights[1], 0.05,
                    "权重比应等于连续加成比: " + weights[0] + "/" + weights[1]);
        }
    }

    // Test scenario: h=0.9 与 h=1.0 的权重差远小于旧阶跃（1.2/1.0），边界处不再跳变
    @Test
    void 阈值边界处权重不再阶跃() {
        NodeMetrics perfect = nodeWithHealth("perfect", 10, 10);
        NodeMetrics nearThreshold = nodeWithHealth("near", 9, 10);

        assertEquals(1.0, perfect.healthRatio(), DELTA);
        assertEquals(0.9, nearThreshold.healthRatio(), DELTA);
        assertFalse(nearThreshold.consecutivelyHealthy(), "9/10 健康不满足旧布尔判定");

        try (DynamicWeightScheduler scheduler =
                     new DynamicWeightScheduler(List.of(perfect, nearThreshold), nodeId -> false)) {
            scheduler.computeAndPublish();
            int[] weights = scheduler.weightsSnapshot();

            double ratio = (double) weights[0] / weights[1];
            double continuousRatio = IntegralHealthBonus.bonus(1.0) / IntegralHealthBonus.bonus(0.9);

            assertEquals(continuousRatio, ratio, 0.05, "权重比应为连续加成比而非阶跃比");
            assertTrue(Math.abs(ratio - 1.2) > 0.15,
                    "权重比不应再出现旧阶跃的 1.2 倍跳变: " + ratio);
        }
    }

    // Test scenario: 熔断 open 的节点权重强制为 0，并被记为不健康；健康节点独占全部量程
    @Test
    void 熔断节点权重归零并记入健康窗口() {
        NodeMetrics open = nodeWithHealth("open", 4, 4);
        NodeMetrics healthy = nodeWithHealth("ok", 4, 4);

        try (DynamicWeightScheduler scheduler = new DynamicWeightScheduler(
                List.of(open, healthy), nodeId -> "open".equals(nodeId))) {
            scheduler.computeAndPublish();
            int[] weights = scheduler.weightsSnapshot();

            assertEquals(0, weights[0], "熔断节点权重必须为 0");
            assertEquals(DynamicWeightScheduler.WEIGHT_SCALE, weights[1]);
            assertEquals(0.75, open.healthRatio(), DELTA, "熔断周期按不健康计入窗口");
            assertEquals(1.0, healthy.healthRatio(), DELTA);
        }
    }

    // Test scenario: Softmax 归一化结果满足和为 1、单调性与平移不变性
    @Test
    void softmax归一化和平移不变性() {
        double[] weights = DynamicWeightScheduler.softmax(new double[]{-1.0, -2.0, -3.0});

        assertEquals(1.0, weights[0] + weights[1] + weights[2], 1e-12);
        assertTrue(weights[0] > weights[1] && weights[1] > weights[2],
                "logit 越大权重越大: " + java.util.Arrays.toString(weights));

        double[] shifted = DynamicWeightScheduler.softmax(new double[]{8.0, 7.0, 6.0});
        assertArrayEquals(weights, shifted, 1e-12, "减去最大 logit 不改变归一化结果");
    }

    // Test scenario: Softmax 对全不可用输入返回全 0，对单个可用输入返回 1
    @Test
    void softmax处理不可用输入() {
        assertArrayEquals(new double[]{0.0, 0.0},
                DynamicWeightScheduler.softmax(new double[]{Double.NEGATIVE_INFINITY,
                        Double.NEGATIVE_INFINITY}),
                DELTA);

        double[] mixed = DynamicWeightScheduler.softmax(
                new double[]{Double.NEGATIVE_INFINITY, Double.NaN, -1.0});
        assertEquals(0.0, mixed[0], DELTA);
        assertEquals(0.0, mixed[1], DELTA);
        assertEquals(1.0, mixed[2], DELTA);
    }

    // Test scenario: 量化把归一化权重映射到 0~100，正权重不会被舍入成 0
    @Test
    void 量化映射到零到一百且不饿死正权重() {
        assertEquals(0, DynamicWeightScheduler.quantize(0.0));
        assertEquals(0, DynamicWeightScheduler.quantize(-0.2));
        assertEquals(0, DynamicWeightScheduler.quantize(Double.NaN));
        assertEquals(1, DynamicWeightScheduler.quantize(1e-9));
        assertEquals(50, DynamicWeightScheduler.quantize(0.5));
        assertEquals(100, DynamicWeightScheduler.quantize(1.0));
        assertEquals(100, DynamicWeightScheduler.quantize(1.5));
    }

    // Test scenario: 代价能量 J 的四项按公式精确求和
    @Test
    void 代价能量四项按公式求和() {
        double expected = Math.exp(1.0) + 4.0 + 4.5 + 0.1;
        assertEquals(expected,
                DynamicWeightScheduler.costEnergy(100.0, 2.0, -3.0, 10.0), 1e-12);
    }

    // Test scenario: 趋势项只惩罚变慢（v>0），μ 为 0 时离散度项定义为 0
    @Test
    void 代价能量对负趋势与零均值降级处理() {
        assertEquals(1.0, DynamicWeightScheduler.costEnergy(0.0, -5.0, 0.0, 10.0), DELTA);
        assertEquals(Math.exp(1.0) + 0.1,
                DynamicWeightScheduler.costEnergy(100.0, -5.0, 0.0, 10.0), 1e-12);
    }

    // Test scenario: 构造参数校验与各访问器返回值（默认参数、兼容构造器）
    @Test
    void 构造参数校验与访问器() {
        NodeMetrics node = new NodeMetrics("n");

        try (DynamicWeightScheduler scheduler =
                     new DynamicWeightScheduler(List.of(node), nodeId -> false)) {
            assertEquals(1.0, scheduler.bonusMin(), DELTA);
            assertEquals(1.2, scheduler.bonusMax(), DELTA);
            assertEquals(1.2, scheduler.integralBonusFactor(), DELTA);
            assertEquals(0.9, scheduler.healthThreshold(), DELTA);
            assertEquals(15.0, scheduler.sigmoidGain(), DELTA);
            assertEquals(1, scheduler.nodeCount());
            assertEquals(List.of(node), scheduler.nodes());
            assertFalse(scheduler.isRunning());
            assertEquals(0, scheduler.weightsSnapshot()[0], "未计算前发布权重应为 0");
            assertEquals(1, scheduler.weights().length());
            assertEquals(0, scheduler.weights().get(0), "只读发布数组与快照一致");
        }

        try (DynamicWeightScheduler custom = new DynamicWeightScheduler(
                List.of(node), nodeId -> false, 1.5)) {
            assertEquals(1.0, custom.bonusMin(), DELTA, "兼容构造器下限固定 1.0");
            assertEquals(1.5, custom.bonusMax(), DELTA);
            assertEquals(1.5, custom.integralBonusFactor(), DELTA);
        }
    }

    // Test scenario: 非法构造参数（空列表、null、参数越界）在构造期即被拒绝
    @Test
    void 非法构造参数被拒绝() {
        NodeMetrics node = new NodeMetrics("n");

        assertThrows(IllegalArgumentException.class,
                () -> new DynamicWeightScheduler(List.of(), nodeId -> false));
        assertThrows(NullPointerException.class,
                () -> new DynamicWeightScheduler(null, nodeId -> false));
        assertThrows(NullPointerException.class,
                () -> new DynamicWeightScheduler(List.of(node), null));
        assertThrows(IllegalArgumentException.class,
                () -> new DynamicWeightScheduler(List.of(node), nodeId -> false, 0.5));
        assertThrows(IllegalArgumentException.class,
                () -> new DynamicWeightScheduler(List.of(node), nodeId -> false,
                        0.5, 1.2, 0.9, 15.0));
        assertThrows(IllegalArgumentException.class,
                () -> new DynamicWeightScheduler(List.of(node), nodeId -> false,
                        1.0, 1.2, -0.1, 15.0));
        assertThrows(IllegalArgumentException.class,
                () -> new DynamicWeightScheduler(List.of(node), nodeId -> false,
                        1.0, 1.2, 0.9, 0.0));
    }

    // Test scenario: start 立即同步发布一次权重且重复启动幂等；close 幂等且状态复位
    @Test
    void 启停幂等且启动时立即发布权重() {
        NodeMetrics node = nodeWithHealth("n", 2, 2);
        DynamicWeightScheduler scheduler =
                new DynamicWeightScheduler(List.of(node), nodeId -> false);

        try {
            scheduler.start();
            scheduler.start();
            assertTrue(scheduler.isRunning());
            assertEquals(DynamicWeightScheduler.WEIGHT_SCALE, scheduler.weightsSnapshot()[0],
                    "启动时应同步计算并发布一次，避免首秒权重全 0");
        } finally {
            scheduler.close();
            scheduler.close();
        }

        assertFalse(scheduler.isRunning());
    }

    /**
     * 构造一个 RTT 固定 50ms、健康占比为 {@code healthy}/{@code window} 的节点。
     * 所有节点 J 完全相同（μ=50、v=a=σ=0），便于单独观察积分加成对权重的影响。
     */
    private static NodeMetrics nodeWithHealth(String nodeId, int healthy, int window) {
        NodeMetrics metrics = new NodeMetrics(nodeId, 0.3, 5, window);
        for (int i = 0; i < healthy; i++) {
            metrics.recordHealth(true);
        }
        for (int i = 0; i < window - healthy; i++) {
            metrics.recordHealth(false);
        }
        metrics.recordSample(50.0);
        return metrics;
    }
}