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

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link IntegralHealthBonus} 的单元测试：连续 sigmoid 积分加成的公式正确性、
 * 区间封闭性（绝不溢出 [1.0, 1.2]）、边界连续性、参数校验，以及旧布尔阶跃对比字段。
 */
public class IntegralHealthBonusTest {

    private static final double DELTA = 1e-12;

    /** sigmoid(1.5) 的精确值，用于校验 h=1 时的加成。 */
    private static final double SIGMOID_1_5 = 0.8175744761936437;

    // Test scenario: h_i 恰好等于阈值时，sigmoid(0)=0.5，加成恰为区间中点 1.1
    @Test
    void 阈值处加成恰为区间中点() {
        double bonus = IntegralHealthBonus.bonus(0.9);
        assertEquals(0.5, IntegralHealthBonus.sigmoid(0.0), DELTA);
        assertEquals(1.1, bonus, DELTA);
    }

    // Test scenario: h_i 取两端时加成严格落在开区间内，不触达也不溢出边界
    @Test
    void 端点处加成严格落在区间内() {
        double low = IntegralHealthBonus.bonus(0.0);
        double high = IntegralHealthBonus.bonus(1.0);

        assertTrue(low > 1.0 && low < 1.0001, "h=0 应只是趋近 1.0 而非等于: " + low);
        assertTrue(high > 1.15 && high <= 1.2, "h=1 应只是趋近 1.2 而非溢出: " + high);
        assertEquals(1.0 + 0.2 * SIGMOID_1_5, high, DELTA);
    }

    // Test scenario: 跨越阈值前后加成连续变化，幅度远小于旧布尔阶跃的 0.2 跳变
    @Test
    void 阈值边界处连续无跳变() {
        double before = IntegralHealthBonus.bonus(0.89);
        double center = IntegralHealthBonus.bonus(0.90);
        double after = IntegralHealthBonus.bonus(0.91);

        assertTrue(before < center, "0.89 的加成应小于阈值处: " + before);
        assertTrue(center < after, "0.91 的加成应大于阈值处: " + after);

        double continuousStep = after - before;
        double legacyStep = Math.abs(IntegralHealthBonus.legacyStepBonus(true)
                - IntegralHealthBonus.legacyStepBonus(false));

        assertTrue(continuousStep < 0.02, "连续版本跨阈值增量应很小: " + continuousStep);
        assertEquals(0.2, legacyStep, DELTA);
        assertTrue(continuousStep < legacyStep / 10.0,
                "连续增量应比旧阶跃小一个数量级: " + continuousStep);
    }

    // Test scenario: h_i 从 0 递增到 1 时加成严格单调递增，且全程不越界
    @Test
    void 健康占比单调递增且全程不越界() {
        double previous = IntegralHealthBonus.bonus(0.0);
        for (int i = 1; i <= 100; i++) {
            double current = IntegralHealthBonus.bonus(i / 100.0);
            assertTrue(current > previous,
                    "h=" + (i / 100.0) + " 的加成未递增: " + current + " <= " + previous);
            assertTrue(current >= 1.0 && current <= 1.2, "加成越界: " + current);
            previous = current;
        }
    }

    // Test scenario: 极端陡峭度与越界输入下，clamp 兜底保证 b_i 仍严格落在 [bMin, bMax]
    @Test
    void 极端增益与越界输入不溢出() {
        double upper = IntegralHealthBonus.bonus(2.0, 1.0, 1.2, 0.9, 1.0e9);
        double lower = IntegralHealthBonus.bonus(-5.0, 1.0, 1.2, 0.9, 1.0e9);

        assertEquals(1.2, upper, DELTA);
        assertEquals(1.0, lower, DELTA);
    }

    // Test scenario: h_i 越出 [0,1] 时被防御性钳位，与端点结果完全一致（不抛异常）
    @Test
    void 越界健康占比被钳位到区间端点() {
        assertEquals(IntegralHealthBonus.bonus(0.0), IntegralHealthBonus.bonus(-0.7), DELTA);
        assertEquals(IntegralHealthBonus.bonus(1.0), IntegralHealthBonus.bonus(3.5), DELTA);
    }

    // Test scenario: 自定义 bMin/bMax/threshold/k 时，阈值点仍严格等于自定义区间中点
    @Test
    void 自定义参数下阈值点等于自定义中点() {
        double bonus = IntegralHealthBonus.bonus(0.75, 1.05, 1.15, 0.75, 20.0);
        assertEquals(1.1, bonus, DELTA);
    }

    // Test scenario: sigmoid 对 NaN 返回 NaN，对 ±∞ 返回 0/1，且数值稳定不产生溢出
    @Test
    void sigmoid数值稳定且对称() {
        assertEquals(0.0, IntegralHealthBonus.sigmoid(-1000.0), DELTA);
        assertEquals(1.0, IntegralHealthBonus.sigmoid(1000.0), DELTA);
        assertEquals(0.5, IntegralHealthBonus.sigmoid(0.0), DELTA);
        assertTrue(Double.isNaN(IntegralHealthBonus.sigmoid(Double.NaN)));
        assertEquals(1.0,
                IntegralHealthBonus.sigmoid(0.7) + IntegralHealthBonus.sigmoid(-0.7), 1e-15);
    }

    // Test scenario: healthRatio 为 NaN 或 ±∞ 时抛出 IllegalArgumentException
    @Test
    void 非有限健康占比被拒绝() {
        assertAll(
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(Double.NaN)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(Double.POSITIVE_INFINITY)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(Double.NEGATIVE_INFINITY))
        );
    }

    // Test scenario: 任一参数非法（bMin<1、bMax<bMin、threshold 越界、k<=0、非有限值）都在计算前抛异常
    @Test
    void 非法参数在计算前被拒绝() {
        assertAll(
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(0.5, 0.9, 1.2, 0.9, 15.0)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(0.5, 1.1, 1.0, 0.9, 15.0)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(0.5, 1.0, 1.2, 1.5, 15.0)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(0.5, 1.0, 1.2, -0.1, 15.0)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(0.5, 1.0, 1.2, 0.9, 0.0)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(0.5, Double.NaN, 1.2, 0.9, 15.0)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(0.5, 1.0, Double.POSITIVE_INFINITY, 0.9, 15.0)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(0.5, 1.0, 1.2, Double.NaN, 15.0)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IntegralHealthBonus.bonus(0.5, 1.0, 1.2, 0.9, Double.POSITIVE_INFINITY))
        );
    }

    // Test scenario: 默认参数对比样本同时输出连续加成与旧布尔阶跃字段
    @Test
    void 对比样本同时给出连续与阶跃字段() {
        IntegralHealthBonus.BonusSample nearThreshold = IntegralHealthBonus.sample(0.9, false);

        assertEquals(0.9, nearThreshold.healthRatio(), DELTA);
        assertEquals(1.1, nearThreshold.continuousBonus(), DELTA);
        assertEquals(1.0, nearThreshold.legacyBonus(), DELTA);
        assertFalse(nearThreshold.legacyHealthy());

        IntegralHealthBonus.BonusSample perfect = IntegralHealthBonus.sample(1.0, true);
        assertEquals(1.2, perfect.legacyBonus(), DELTA);
        assertTrue(perfect.legacyHealthy());
        assertTrue(perfect.continuousBonus() < 1.2,
                "满窗时连续加成仍应小于阶跃上限: " + perfect.continuousBonus());
    }

    // Test scenario: 自定义参数版本生成对比样本时同时钳位 h_i 并套用自定义区间
    @Test
    void 对比样本支持自定义参数并钳位占比() {
        IntegralHealthBonus.BonusSample sample =
                IntegralHealthBonus.sample(1.4, false, 1.05, 1.15, 0.5, 4.0);

        assertEquals(1.0, sample.healthRatio(), DELTA);
        assertEquals(1.05 + 0.1 * 0.8807970779778823, sample.continuousBonus(), DELTA);
        assertEquals(1.05, sample.legacyBonus(), DELTA);
        assertFalse(sample.legacyHealthy());
    }

    // Test scenario: 对比样本在参数非法时同样在计算前抛异常
    @Test
    void 对比样本拒绝非法参数() {
        assertThrows(IllegalArgumentException.class,
                () -> IntegralHealthBonus.sample(0.5, true, 0.5, 1.2, 0.9, 15.0));
    }

    // Test scenario: 旧布尔阶跃字段严格保持 1.2 / 1.0 两个取值，供压测对比
    @Test
    void 旧布尔阶跃保持二元取值() {
        assertEquals(1.2, IntegralHealthBonus.legacyStepBonus(true), DELTA);
        assertEquals(1.0, IntegralHealthBonus.legacyStepBonus(false), DELTA);
    }
}