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

package com.example.dns.upstream;

import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;

/**
 * 转发器运行统计快照（线程安全计数）。
 */
public final class UpstreamStats {

    public final LongAdder total = new LongAdder();
    public final LongAdder success = new LongAdder();
    public final LongAdder failed = new LongAdder();
    public final LongAdder failover = new LongAdder();
    public final LongAdder rejected = new LongAdder();
    public final LongAdder timeouts = new LongAdder();
    /** 域名分流命中且专属上游成功应答的次数。 */
    public final LongAdder routedHits = new LongAdder();
    /** 域名分流命中但专属上游已熔断、自动降级回默认调度引擎的次数。 */
    public final LongAdder routedDegraded = new LongAdder();
    public final AtomicLong lastLatencyMs = new AtomicLong();

    public record Snapshot(
            long total, long success, long failed, long failover,
            long rejected, long timeouts, long lastLatencyMs,
            long routedHits, long routedDegraded) {
    }

    public Snapshot snapshot() {
        return new Snapshot(total.sum(), success.sum(), failed.sum(), failover.sum(),
                rejected.sum(), timeouts.sum(), lastLatencyMs.get(),
                routedHits.sum(), routedDegraded.sum());
    }

    @Override
    public String toString() {
        Snapshot s = snapshot();
        return "UpstreamStats{total=" + s.total() + ", success=" + s.success()
                + ", failed=" + s.failed() + ", failover=" + s.failover()
                + ", rejected=" + s.rejected() + ", timeouts=" + s.timeouts()
                + ", routedHits=" + s.routedHits() + ", routedDegraded=" + s.routedDegraded()
                + ", lastLatencyMs=" + s.lastLatencyMs() + "}";
    }
}