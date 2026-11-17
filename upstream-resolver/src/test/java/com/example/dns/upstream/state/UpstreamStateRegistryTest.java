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

package com.example.dns.upstream.state;

import com.example.dns.upstream.UpstreamEndpoint;
import com.example.dns.upstream.health.UpstreamHealth;
import com.example.dns.upstream.scheduler.NodeMetrics;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link UpstreamStateRegistry} 单元测试：
 * 覆盖节点身份计算（authority + 序号）、签名比对、同参数状态复用、
 * 原地重置、阈值变更后的状态隔离、以及删除节点后的条目清理。
 */
public class UpstreamStateRegistryTest {

    private static final int THRESHOLD = 3;
    private static final long COOLDOWN_MS = 10_000L;

    // 场景：同一 authority 重复出现时按出现序生成序号，且与列表全局下标无关
    @Test
    void identitiesOfAppendsOccurrenceSuffixPerAuthority() {
        List<UpstreamEndpoint> endpoints = List.of(
                UpstreamEndpoint.udp("10.0.0.1", 53),
                UpstreamEndpoint.udp("10.0.0.1", 53),
                UpstreamEndpoint.udp("10.0.0.2", 53));

        assertEquals(List.of("10.0.0.1:53#0", "10.0.0.1:53#1", "10.0.0.2:53#0"),
                UpstreamStateRegistry.identitiesOf(endpoints),
                "身份序列必须按 authority 的首次/再次出现顺序编号");
    }

    // 场景：删除前面的节点后，存活节点的身份不得发生偏移（A,B -> B，B 仍是 #0）
    @Test
    void identitiesOfKeepsOccurrenceIndexWhenLeadingNeighbourRemoved() {
        List<UpstreamEndpoint> before = List.of(
                UpstreamEndpoint.udp("10.0.0.1", 53),
                UpstreamEndpoint.udp("10.0.0.2", 53));
        List<UpstreamEndpoint> after = List.of(UpstreamEndpoint.udp("10.0.0.2", 53));

        assertEquals("10.0.0.2:53#0", UpstreamStateRegistry.identitiesOf(before).get(1),
                "前置条件：删除前 10.0.0.2 的身份是 #0");
        assertEquals(List.of("10.0.0.2:53#0"), UpstreamStateRegistry.identitiesOf(after),
                "删除 10.0.0.1 后，10.0.0.2 的状态不得被旧 #1 身份串扰");
    }

    // 场景：两条完全相同的 host:port 各自独立，一条熔断不得污染另一条
    @Test
    void duplicateEndpointsKeepIndependentCircuitBreakers() {
        UpstreamStateRegistry registry = new UpstreamStateRegistry();
        UpstreamHealth first = registry.healthFor("10.0.0.9:53#0", THRESHOLD, COOLDOWN_MS);
        UpstreamHealth second = registry.healthFor("10.0.0.9:53#1", THRESHOLD, COOLDOWN_MS);
        assertNotSame(first, second);

        openCircuit(first);

        assertTrue(first.isOpen(), "第一条重复条目应处于熔断状态");
        assertFalse(second.isOpen(), "第二条重复条目不得被第一条的熔断状态串扰");
        assertEquals(2, registry.trackedHealthCount());
    }

    // 场景：增删节点或重排都会改变签名，未变化时签名保持一致
    @Test
    void signatureOfDetectsAdditionRemovalAndReorder() {
        List<String> baseline = UpstreamStateRegistry.signatureOf(List.of(
                UpstreamEndpoint.udp("10.0.0.1", 53),
                UpstreamEndpoint.udp("10.0.0.2", 53)));
        List<String> same = UpstreamStateRegistry.signatureOf(List.of(
                UpstreamEndpoint.udp("10.0.0.1", 53),
                UpstreamEndpoint.udp("10.0.0.2", 53)));
        List<String> reordered = UpstreamStateRegistry.signatureOf(List.of(
                UpstreamEndpoint.udp("10.0.0.2", 53),
                UpstreamEndpoint.udp("10.0.0.1", 53)));
        List<String> removed = UpstreamStateRegistry.signatureOf(List.of(
                UpstreamEndpoint.udp("10.0.0.1", 53)));
        List<String> added = UpstreamStateRegistry.signatureOf(List.of(
                UpstreamEndpoint.udp("10.0.0.1", 53),
                UpstreamEndpoint.udp("10.0.0.2", 53),
                UpstreamEndpoint.udp("10.0.0.3", 53)));

        assertEquals(baseline, same, "节点集合与顺序不变时签名必须一致（不触发重置）");
        assertNotEquals(baseline, reordered, "重排节点必须改变签名");
        assertNotEquals(baseline, removed, "删除节点必须改变签名");
        assertNotEquals(baseline, added, "新增节点必须改变签名");
        assertTrue(UpstreamStateRegistry.signatureOf(List.of()).isEmpty(),
                "空上游列表的签名为空");
    }

    // 场景：节点与阈值未变时复用同一熔断器，熔断 open 状态跨热更新仍然生效
    @Test
    void healthForReusesSameInstanceForUnchangedParameters() {
        UpstreamStateRegistry registry = new UpstreamStateRegistry();
        UpstreamHealth health = registry.healthFor("10.0.0.1:53#0", THRESHOLD, COOLDOWN_MS);
        openCircuit(health);
        assertTrue(health.isOpen(), "前置条件：连续失败达到阈值后必须熔断");

        UpstreamHealth reused = registry.healthFor("10.0.0.1:53#0", THRESHOLD, COOLDOWN_MS);

        assertSame(health, reused, "参数未变时必须复用同一 UpstreamHealth 实例");
        assertTrue(reused.isOpen(), "复用实例必须保留熔断 open 状态");
        assertEquals(THRESHOLD, reused.consecutiveFailures(),
                "复用实例必须保留连续失败计数");
        assertEquals(1, registry.trackedHealthCount(), "复用时不得产生重复条目");
    }

    // 场景：节点指标跨热更新复用，RTT 积分与样本计数不得归零
    @Test
    void metricsForReusesSameInstanceSoRttSamplesSurviveHotUpdate() {
        UpstreamStateRegistry registry = new UpstreamStateRegistry();
        NodeMetrics metrics = registry.metricsFor("10.0.0.1:53#0");
        metrics.recordSample(120.0);
        metrics.recordSample(90.0);
        metrics.recordSample(100.0);

        NodeMetrics reused = registry.metricsFor("10.0.0.1:53#0");

        assertSame(metrics, reused, "热更新重建装配时必须复用同一 NodeMetrics 实例");
        assertEquals(3L, reused.sampleCount(), "复用实例的 RTT 样本数不得归零");
        // EMA(α=0.3)：120 → 0.3*90+0.7*120=111 → 0.3*100+0.7*111=107.7
        assertEquals(107.7, reused.mu(), 1e-9,
                "复用实例的 EMA RTT 必须保持热更新前的数值");
        assertEquals(1, registry.trackedMetricsCount());
    }

    // 场景：管理端一键重置原地清零熔断与指标，但不更换实例引用
    @Test
    void resetClearsHealthAndMetricsWithoutReplacingInstances() {
        UpstreamStateRegistry registry = new UpstreamStateRegistry();
        UpstreamHealth health = registry.healthFor("10.0.0.1:53#0", THRESHOLD, COOLDOWN_MS);
        NodeMetrics metrics = registry.metricsFor("10.0.0.1:53#0");
        openCircuit(health);
        metrics.recordSample(200.0);
        metrics.recordHealth(false);

        registry.reset();

        assertSame(health, registry.healthFor("10.0.0.1:53#0", THRESHOLD, COOLDOWN_MS),
                "重置必须原地生效，不得更换熔断器实例");
        assertEquals(0, health.consecutiveFailures(), "重置后连续失败计数必须清零");
        assertFalse(health.isOpen(), "重置后熔断必须立即关闭");
        assertSame(metrics, registry.metricsFor("10.0.0.1:53#0"),
                "重置必须原地生效，不得更换指标实例");
        assertEquals(0L, metrics.sampleCount(), "重置后 RTT 样本数必须清零");
        assertEquals(0.0, metrics.mu(), 1e-9, "重置后 EMA RTT 必须归零");
        assertFalse(metrics.consecutivelyHealthy(), "重置后积分健康窗口必须重新累计");
    }

    // 场景：阈值变更后生成新的熔断器，旧连续失败计数不得沿用
    @Test
    void healthForChangedThresholdDoesNotInheritFailureCount() {
        UpstreamStateRegistry registry = new UpstreamStateRegistry();
        UpstreamHealth strict = registry.healthFor("10.0.0.1:53#0", THRESHOLD, COOLDOWN_MS);
        strict.recordFailure();
        strict.recordFailure();
        assertEquals(2, strict.consecutiveFailures());

        UpstreamHealth looser = registry.healthFor("10.0.0.1:53#0", 5, COOLDOWN_MS);

        assertNotSame(strict, looser, "阈值变化必须生成新的熔断器实例");
        assertEquals(0, looser.consecutiveFailures(), "新阈值的熔断器不得继承旧失败计数");
        assertFalse(looser.isOpen());
        assertEquals(2, registry.trackedHealthCount(),
                "旧参数 key 在新阈值生效前仍存在，retain 后才会被淘汰");

        registry.retain(List.of(UpstreamEndpoint.udp("10.0.0.1", 53)), 5, COOLDOWN_MS);

        assertEquals(1, registry.trackedHealthCount(), "retain 必须清理阈值变更遗留的旧 key");
        assertSame(looser, registry.healthFor("10.0.0.1:53#0", 5, COOLDOWN_MS));
    }

    // 场景：删除节点后 registry 条目被清理；同地址重新加入时状态为全新
    @Test
    void retainEvictsRemovedNodesAndRevivesThemWithCleanState() {
        UpstreamStateRegistry registry = new UpstreamStateRegistry();
        openCircuit(registry.healthFor("10.0.0.1:53#0", THRESHOLD, COOLDOWN_MS));
        openCircuit(registry.healthFor("10.0.0.2:53#0", THRESHOLD, COOLDOWN_MS));
        registry.metricsFor("10.0.0.1:53#0").recordSample(50.0);
        registry.metricsFor("10.0.0.2:53#0").recordSample(60.0);
        assertEquals(2, registry.trackedHealthCount());
        assertEquals(2, registry.trackedMetricsCount());

        registry.retain(List.of(UpstreamEndpoint.udp("10.0.0.2", 53)), THRESHOLD, COOLDOWN_MS);

        assertFalse(registry.tracks("10.0.0.1:53#0"), "被删除节点的指标条目必须被淘汰");
        assertTrue(registry.tracks("10.0.0.2:53#0"), "存活节点的条目必须保留");
        assertEquals(1, registry.trackedMetricsCount());
        assertEquals(1, registry.trackedHealthCount());

        UpstreamHealth revived = registry.healthFor("10.0.0.1:53#0", THRESHOLD, COOLDOWN_MS);
        assertFalse(revived.isOpen(), "重新添加的节点不得直接处于熔断状态（否则用户无法排查）");
        assertEquals(0, revived.consecutiveFailures());
        assertEquals(0L, registry.metricsFor("10.0.0.1:53#0").sampleCount(),
                "重新添加的节点 RTT 积分必须从零开始");
    }

    // 场景：非法身份入参必须快速失败，避免把状态挂到空身份上
    @Test
    void blankIdentityIsRejected() {
        UpstreamStateRegistry registry = new UpstreamStateRegistry();

        assertThrows(IllegalArgumentException.class,
                () -> registry.healthFor(null, THRESHOLD, COOLDOWN_MS),
                "null 身份必须拒绝");
        assertThrows(IllegalArgumentException.class,
                () -> registry.healthFor("  ", THRESHOLD, COOLDOWN_MS),
                "空白身份必须拒绝");
        assertThrows(IllegalArgumentException.class,
                () -> registry.metricsFor(""), "空身份必须拒绝");
        assertEquals(0, registry.trackedHealthCount());
        assertEquals(0, registry.trackedMetricsCount());
    }

    private static void openCircuit(UpstreamHealth health) {
        for (int i = 0; i < THRESHOLD; i++) {
            health.recordFailure();
        }
    }
}