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

package com.example.dns.upstream.selector;

import com.example.dns.api.DnsRequest;
import com.example.dns.api.RecordType;
import com.example.dns.upstream.UpstreamCandidate;
import com.example.dns.upstream.UpstreamEndpoint;
import com.example.dns.upstream.health.UpstreamHealth;
import com.example.dns.upstream.transport.UpstreamTransport;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link RoundRobinSelector} 单元测试：
 * 覆盖健康子集轮转、熔断节点末尾兜底、全健康时与原实现逐次等价、
 * 单健康与全熔断分支、构造入参防御以及返回快照独立性。
 */
public class RoundRobinSelectorTest {

    private static final DnsRequest REQUEST = new DnsRequest(
            "test-id", "127.0.0.1", "example.com", RecordType.A,
            true, System.currentTimeMillis(), new byte[]{0});

    @Test
    void circuitBreakerSkewIsEliminatedOverSixHundredSelections() {
        // 场景：3 个节点中 1 个熔断，连续 600 次首选必须在两个健康节点上严格 300/300
        UpstreamHealth healthA = healthy();
        UpstreamHealth healthB = healthy();
        UpstreamHealth healthDead = healthy();
        healthDead.recordFailure();
        assertTrue(healthDead.isOpen(), "前置条件：目标节点必须已处于熔断状态");

        UpstreamCandidate a = candidate("10.0.0.1", 53, healthA);
        UpstreamCandidate dead = candidate("10.0.0.2", 53, healthDead);
        UpstreamCandidate b = candidate("10.0.0.3", 53, healthB);
        RoundRobinSelector selector = new RoundRobinSelector(List.of(a, dead, b));

        Map<String, Integer> preferredCounts = new HashMap<>();
        int degradedLastCount = 0;
        for (int i = 0; i < 600; i++) {
            List<UpstreamCandidate> ordered = selector.candidates(REQUEST);
            assertEquals(3, ordered.size(), "每次调度都应返回全部候选");
            if (ordered.get(2) == dead) {
                degradedLastCount++;
            }
            preferredCounts.merge(ordered.get(0).authority(), 1, Integer::sum);
        }

        assertEquals(300, preferredCounts.get("10.0.0.1:53"),
                "600 次轮询中首个健康节点应严格首选 300 次，实际: " + preferredCounts);
        assertEquals(300, preferredCounts.get("10.0.0.3:53"),
                "600 次轮询中第二个健康节点应严格首选 300 次，实际: " + preferredCounts);
        assertFalse(preferredCounts.containsKey("10.0.0.2:53"),
                "熔断节点不得成为首选，实际: " + preferredCounts);
        assertEquals(600, preferredCounts.values().stream().mapToInt(Integer::intValue).sum());
        assertEquals(600, degradedLastCount, "熔断节点应在每次调度中排在末尾作为兜底");
    }

    @Test
    void healthyRotationCycleIsStrictlyAlternating() {
        // 场景：2 健康 + 1 熔断时，首选序列应按 h0、h1 严格交替（周期为 2）
        UpstreamHealth healthA = healthy();
        UpstreamHealth healthDead = healthy();
        UpstreamHealth healthB = healthy();
        healthDead.recordFailure();

        UpstreamCandidate a = candidate("10.1.0.1", 53, healthA);
        UpstreamCandidate dead = candidate("10.1.0.2", 53, healthDead);
        UpstreamCandidate b = candidate("10.1.0.3", 53, healthB);
        RoundRobinSelector selector = new RoundRobinSelector(List.of(a, dead, b));

        assertEquals(List.of(a, b, dead), selector.candidates(REQUEST));
        assertEquals(List.of(b, a, dead), selector.candidates(REQUEST));
        assertEquals(List.of(a, b, dead), selector.candidates(REQUEST));
        assertEquals(List.of(b, a, dead), selector.candidates(REQUEST));
    }

    @Test
    void allHealthyStillRotatesInOriginalFullSetOrder() {
        // 场景：3 个节点全部健康时，游标按全量候选数轮转，保持与原实现逐次等价
        UpstreamCandidate a = candidate("10.2.0.1", 53, healthy());
        UpstreamCandidate b = candidate("10.2.0.2", 53, healthy());
        UpstreamCandidate c = candidate("10.2.0.3", 53, healthy());
        RoundRobinSelector selector = new RoundRobinSelector(List.of(a, b, c));

        assertEquals(List.of(a, b, c), selector.candidates(REQUEST));
        assertEquals(List.of(b, c, a), selector.candidates(REQUEST));
        assertEquals(List.of(c, a, b), selector.candidates(REQUEST));
        assertEquals(List.of(a, b, c), selector.candidates(REQUEST));
        assertEquals(List.of(b, c, a), selector.candidates(REQUEST));
        assertEquals(List.of(c, a, b), selector.candidates(REQUEST));
    }

    @Test
    void allHealthyDistributionIsEvenOverSixHundredSelections() {
        // 场景：3 个节点全部健康时，600 次首选应严格均分为 200/200/200
        UpstreamCandidate a = candidate("10.3.0.1", 53, healthy());
        UpstreamCandidate b = candidate("10.3.0.2", 53, healthy());
        UpstreamCandidate c = candidate("10.3.0.3", 53, healthy());
        RoundRobinSelector selector = new RoundRobinSelector(List.of(a, b, c));

        Map<String, Integer> preferredCounts = new HashMap<>();
        for (int i = 0; i < 600; i++) {
            preferredCounts.merge(selector.candidates(REQUEST).get(0).authority(), 1, Integer::sum);
        }

        assertEquals(Map.of("10.3.0.1:53", 200, "10.3.0.2:53", 200, "10.3.0.3:53", 200),
                preferredCounts);
    }

    @Test
    void singleHealthyCandidateIsAlwaysPreferredAndDegradedKeepOrder() {
        // 场景：仅 1 个健康节点、2 个熔断节点时，健康节点恒为首选，熔断节点按配置顺序垫底
        UpstreamHealth deadA = healthy();
        UpstreamHealth deadB = healthy();
        deadA.recordFailure();
        deadB.recordFailure();
        assertTrue(deadA.isOpen() && deadB.isOpen(), "前置条件：两个目标节点必须已熔断");
        UpstreamCandidate dead1 = candidate("10.4.0.1", 53, deadA);
        UpstreamCandidate alive = candidate("10.4.0.2", 53, healthy());
        UpstreamCandidate dead2 = candidate("10.4.0.3", 53, deadB);
        RoundRobinSelector selector = new RoundRobinSelector(List.of(dead1, alive, dead2));

        for (int i = 0; i < 600; i++) {
            List<UpstreamCandidate> ordered = selector.candidates(REQUEST);
            assertSame(alive, ordered.get(0), "唯一健康节点必须在第 " + i + " 次调度中首选");
            assertEquals(List.of(alive, dead1, dead2), ordered,
                    "熔断节点应保持配置顺序排在健康节点之后");
        }
    }

    @Test
    void allDegradedKeepsConfiguredOrderAndDoesNotAdvanceCursor() {
        // 场景：全部熔断时按配置顺序返回，且游标不推进；恢复 2 个节点后仍从首个健康节点开始
        UpstreamHealth healthA = healthy();
        UpstreamHealth healthB = healthy();
        UpstreamHealth healthC = healthy();
        healthA.recordFailure();
        healthB.recordFailure();
        healthC.recordFailure();
        assertTrue(healthA.isOpen() && healthB.isOpen() && healthC.isOpen(),
                "前置条件：三个节点必须全部熔断");

        UpstreamCandidate a = candidate("10.5.0.1", 53, healthA);
        UpstreamCandidate b = candidate("10.5.0.2", 53, healthB);
        UpstreamCandidate c = candidate("10.5.0.3", 53, healthC);
        RoundRobinSelector selector = new RoundRobinSelector(List.of(a, b, c));

        for (int i = 0; i < 3; i++) {
            assertEquals(List.of(a, b, c), selector.candidates(REQUEST),
                    "全熔断时应按配置顺序兜底，且不应推进健康游标");
        }

        healthA.recordSuccess();
        healthB.recordSuccess();
        assertEquals(List.of(a, b, c), selector.candidates(REQUEST),
                "恢复后首次调度应从健康子集第一个节点开始，证明全熔断期间游标未推进");
        assertEquals(List.of(b, a, c), selector.candidates(REQUEST));
    }

    @Test
    void constructorRejectsNullOrEmptyCandidates() {
        // 场景：构造入参为 null 或空列表时快速失败，避免运行期对空集合取模
        IllegalArgumentException nullEx = assertThrows(IllegalArgumentException.class,
                () -> new RoundRobinSelector(null));
        assertEquals("candidates 不能为空", nullEx.getMessage());

        IllegalArgumentException emptyEx = assertThrows(IllegalArgumentException.class,
                () -> new RoundRobinSelector(List.of()));
        assertEquals("candidates 不能为空", emptyEx.getMessage());
    }

    @Test
    void constructorCopiesCandidateListDefensively() {
        // 场景：构造时拷贝候选列表，外部修改源列表不得影响内部调度集合
        UpstreamCandidate a = candidate("10.6.0.1", 53, healthy());
        UpstreamCandidate b = candidate("10.6.0.2", 53, healthy());
        List<UpstreamCandidate> source = new ArrayList<>(List.of(a, b));
        RoundRobinSelector selector = new RoundRobinSelector(source);

        source.clear();
        assertEquals(List.of(a, b), selector.candidates(REQUEST));
        assertEquals(List.of(b, a), selector.candidates(REQUEST));
    }

    @Test
    void returnedListIsFreshSnapshotEachCall() {
        // 场景：每次返回独立快照，外部修改返回列表不得污染内部候选集合与游标
        UpstreamCandidate a = candidate("10.7.0.1", 53, healthy());
        UpstreamCandidate b = candidate("10.7.0.2", 53, healthy());
        RoundRobinSelector selector = new RoundRobinSelector(List.of(a, b));

        List<UpstreamCandidate> first = selector.candidates(REQUEST);
        first.clear();
        assertEquals(List.of(b, a), selector.candidates(REQUEST),
                "清空上一次返回列表后，下一次调度仍应返回完整候选且游标正常推进");
    }

    private static UpstreamHealth healthy() {
        return new UpstreamHealth(1, 60_000);
    }

    private static UpstreamCandidate candidate(String host, int port, UpstreamHealth health) {
        UpstreamEndpoint endpoint = UpstreamEndpoint.udp(host, port);
        return new UpstreamCandidate(endpoint, new StubTransport(endpoint.authority()), health);
    }

    /** 传输层桩：调度测试不发起网络交互，仅提供 authority 标识。 */
    private static final class StubTransport implements UpstreamTransport {

        private final String authority;

        private StubTransport(String authority) {
            this.authority = authority;
        }

        @Override
        public String authority() {
            return authority;
        }

        @Override
        public byte[] exchange(byte[] query, Duration timeout) {
            throw new UnsupportedOperationException("调度测试不应发起真实上游请求");
        }

        @Override
        public void close() {
            // 无资源可释放
        }
    }
}