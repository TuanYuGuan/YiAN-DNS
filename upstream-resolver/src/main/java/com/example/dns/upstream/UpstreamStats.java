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
    public final AtomicLong lastLatencyMs = new AtomicLong();

    public record Snapshot(
            long total, long success, long failed, long failover,
            long rejected, long timeouts, long lastLatencyMs) {
    }

    public Snapshot snapshot() {
        return new Snapshot(total.sum(), success.sum(), failed.sum(), failover.sum(),
                rejected.sum(), timeouts.sum(), lastLatencyMs.get());
    }

    @Override
    public String toString() {
        Snapshot s = snapshot();
        return "UpstreamStats{total=" + s.total() + ", success=" + s.success()
                + ", failed=" + s.failed() + ", failover=" + s.failover()
                + ", rejected=" + s.rejected() + ", timeouts=" + s.timeouts()
                + ", lastLatencyMs=" + s.lastLatencyMs() + "}";
    }
}