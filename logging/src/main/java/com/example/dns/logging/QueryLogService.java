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

package com.example.dns.logging;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Predicate;

/**
 * 查询日志核心服务：内存统计 + 内存环形缓冲 + 异步落盘三合一。
 * <p>
 * 数据流：append（DNS 处理线程，O(1) 无锁统计）→ 有界队列（背压计数）→
 * 单写线程批量 drain → {@link QueryLogStore}（v1.1.0-Beta3 起唯一实现为
 * SQLite {@code SqliteQueryLogStore}，JSONL 文件通道已整体移除）。
 * 统计：小时桶环形滚动（窗口 = {@code logging.statsRetentionHours}），
 * statistics(topN) 聚合窗口内有效桶，不回读磁盘。
 * 内存缓冲：固定容量环形数组保留最近 maxEntries 条，供 recentEntries 检索；
 * 重启场景由 {@link #bootstrap(java.util.List)} 从 SQLite 回填历史条目。
 */
public final class QueryLogService implements QueryLogWriter {

    private static final long HOUR_MS = 3_600_000L;

    private static final long PURGE_INTERVAL_MS = 3_600_000L;

    private final QueryLogConfig config;
    private final QueryLogStore store;
    private final QueryLogEntry[] ring;
    private final AtomicInteger ringCursor = new AtomicInteger();
    private final AtomicLong ringSize = new AtomicLong();
    private final LongAdder allTimeTotal = new LongAdder();
    private final LongAdder allTimeBlocked = new LongAdder();
    private final AtomicLong droppedByBuffer = new AtomicLong();
    private final BlockingQueue<QueryLogEntry> queue;
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final AtomicBoolean closeInvoked = new AtomicBoolean(false);
    private final Thread worker;
    private final int bucketCount;
    private final HourBucket[] buckets;
    private volatile long lastPurgeEpochMs;

    private QueryLogService(QueryLogConfig config, QueryLogStore store) {
        this.config = config;
        this.store = store;
        this.ring = new QueryLogEntry[config.maxEntries()];
        this.queue = new LinkedBlockingQueue<>(config.bufferSize());
        this.bucketCount = Math.max(1, Math.min(config.statsRetentionHours(), 8760));
        this.buckets = new HourBucket[bucketCount];
        for (int i = 0; i < bucketCount; i++) {
            buckets[i] = new HourBucket();
        }
        this.lastPurgeEpochMs = System.currentTimeMillis();
        this.worker = Thread.ofVirtual().name("querylog-writer").start(this::drainLoop);
    }

    /**
     * 装配入口（v1.1.0-Beta3 起唯一持久化通道为 SQLite）：由 dns-proxy 注入
     * {@code SqliteQueryLogStore}；SQLite 不可用时传 null（或改用 {@link #inMemory(int)}），
     * 系统降级为纯内存模式——环形缓冲仅供查看，进程退出即清空。
     * <p>
     * 旧的 JSONL 工厂 {@code QueryLogStores.create(config)} 已随文件通道一并移除。
     *
     * @param config 运行配置（环形缓冲容量/队列容量/统计窗口由它决定）
     * @param store  持久化 store，可为 null（等价内存模式）
     * @return 已完成后台写线程启动的服务实例
     */
    public static QueryLogService create(QueryLogConfig config, QueryLogStore store) {
        return new QueryLogService(config, store);
    }

    /**
     * 启动回填：把重启前持久化的近期条目填入内存环形缓冲，使查询日志页面
     * 在重启后仍能展示历史数据（"重启不丢失"）。
     * <p>
     * 只回填环形缓冲（供 {@link #recentEntries} 检索），<b>不</b>进入落盘队列、
     * 不影响统计计数——统计恢复由 SQLite 统计快照通道单独 seed，避免双计。
     * 必须在查询流水线启动前调用，保证与异步写线程无竞态。
     *
     * @param historical 按时间升序的历史条目；null 元素被忽略
     */
    public synchronized void bootstrap(List<QueryLogEntry> historical) {
        if (historical == null || historical.isEmpty()) {
            return;
        }
        for (QueryLogEntry entry : historical) {
            if (entry == null) {
                continue;
            }
            int cursor = ringCursor.getAndIncrement() % ring.length;
            ring[cursor] = entry;
            ringSize.incrementAndGet();
        }
    }

    public static QueryLogService inMemory(int maxEntries) {
        return new QueryLogService(QueryLogConfig.memoryOnly(maxEntries), null);
    }

    public QueryLogConfig config() {
        return config;
    }

    @Override
    public void append(QueryLogEntry entry) {
        if (!config.enabled() || !running.get() || entry == null) {
            return;
        }
        record(entry);
        if (!queue.offer(entry)) {
            droppedByBuffer.incrementAndGet();
        }
    }

    private void record(QueryLogEntry entry) {
        allTimeTotal.increment();
        if (entry.blocked()) {
            allTimeBlocked.increment();
        }
        int cursor = ringCursor.getAndIncrement() % ring.length;
        ring[cursor] = entry;
        ringSize.incrementAndGet();

        long hour = Math.floorDiv(entry.timestampEpochMs(), HOUR_MS);
        int idx = (int) Math.floorMod(hour, bucketCount);
        HourBucket bucket = buckets[idx];
        if (bucket.hour != hour) {
            synchronized (bucket) {
                if (bucket.hour != hour) {
                    bucket.reset(hour);
                }
            }
        }
        bucket.record(entry);
    }

    public QueryLogStats statistics(int topN) {
        long now = System.currentTimeMillis();
        long currentHour = Math.floorDiv(now, HOUR_MS);
        long oldestHour = currentHour - bucketCount + 1;
        long total = 0;
        long blocked = 0;
        long cached = 0;
        long nx = 0;
        Map<String, LongAdder> merged = new ConcurrentHashMap<>();
        Map<String, LongAdder> mergedBlocked = new ConcurrentHashMap<>();
        for (HourBucket bucket : buckets) {
            long hour = bucket.hour;
            if (hour < oldestHour || hour > currentHour) {
                continue;
            }
            total += bucket.total.sum();
            blocked += bucket.blocked.sum();
            cached += bucket.cached.sum();
            nx += bucket.nx.sum();
            for (Map.Entry<String, LongAdder> e : bucket.domains.entrySet()) {
                merged.computeIfAbsent(e.getKey(), k -> new LongAdder()).add(e.getValue().sum());
            }
            for (Map.Entry<String, LongAdder> e : bucket.blockedDomains.entrySet()) {
                mergedBlocked.computeIfAbsent(e.getKey(), k -> new LongAdder()).add(e.getValue().sum());
            }
        }
        int limit = Math.max(0, topN);
        List<QueryLogStats.TopDomain> top = toTopDomains(merged, limit);
        List<QueryLogStats.TopDomain> topBlocked = toTopDomains(mergedBlocked, limit);
        return new QueryLogStats(
                oldestHour * HOUR_MS,
                (currentHour + 1) * HOUR_MS,
                total, blocked, cached, nx,
                allTimeTotal.sum(), allTimeBlocked.sum(),
                Math.min(ringSize.get(), ring.length),
                droppedByBuffer.get(),
                top, topBlocked);
    }

    private static List<QueryLogStats.TopDomain> toTopDomains(Map<String, LongAdder> merged, int limit) {
        return merged.entrySet().stream()
                .sorted(Map.Entry.<String, LongAdder>comparingByValue(Comparator.comparingLong(LongAdder::sum))
                        .reversed().thenComparing(Map.Entry.comparingByKey()))
                .limit(limit)
                .map(e -> new QueryLogStats.TopDomain(e.getKey(), e.getValue().sum()))
                .toList();
    }

    public List<QueryLogEntry> recentEntries(int limit) {
        return recentEntries(limit, entry -> true);
    }

    /**
     * 从内存环形缓冲区倒序扫描最近条目，按 filter 过滤，最多返回 limit 条。
     * 管理面低频查询使用，扫描上限为环形容量（maxEntries）。
     */
    public List<QueryLogEntry> recentEntries(int limit, Predicate<QueryLogEntry> filter) {
        int count = (int) Math.min(ringSize.get(), ring.length);
        if (limit <= 0 || count == 0) {
            return List.of();
        }
        List<QueryLogEntry> result = new ArrayList<>(Math.min(limit, count));
        int cursor = ringCursor.get();
        for (int i = 0; i < count && result.size() < limit; i++) {
            int idx = Math.floorMod(cursor - 1 - i, ring.length);
            QueryLogEntry entry = ring[idx];
            if (entry != null && (filter == null || filter.test(entry))) {
                result.add(entry);
            }
        }
        return List.copyOf(result);
    }

    public long enqueuedCount() {
        return queue.size();
    }

    /** 清空内存环形缓冲并将落盘数据一并删除（不影响统计计数）。 */
    public synchronized void clearEntries() throws IOException {
        java.util.Arrays.fill(ring, null);
        ringCursor.set(0);
        ringSize.set(0);
        queue.clear();
        if (store != null) {
            store.clear();
        }
    }

    /** 清零统计：小时桶、累计计数、拦截/缓存/域名排行、缓冲丢弃计数。 */
    public void clearStatistics() {
        allTimeTotal.reset();
        allTimeBlocked.reset();
        droppedByBuffer.set(0);
        for (HourBucket bucket : buckets) {
            synchronized (bucket) {
                bucket.reset(Long.MIN_VALUE);
            }
        }
    }

    @Override
    public void flush() {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (!queue.isEmpty() && System.nanoTime() < deadline) {
            LockSupport.parkNanos(1_000_000L);
        }
        if (store != null) {
            try {
                store.flush();
            } catch (IOException ignored) {
            }
        }
    }

    @Override
    public void close() {
        // 幂等保护：SQLite ShutdownHook 与 dns-proxy 的 app.close() 可能在停机时
        // 并发触发同一 close()，仅允许第一个调用者执行完整关闭序列。
        if (!closeInvoked.compareAndSet(false, true)) {
            return;
        }
        running.set(false);
        worker.interrupt();
        try {
            worker.join(3_000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        drainRemaining();
        if (store != null) {
            try {
                store.close();
            } catch (IOException ignored) {
            }
        }
    }

    private void drainRemaining() {
        QueryLogEntry entry;
        while ((entry = queue.poll()) != null) {
            writeOne(entry);
        }
    }

    private void drainLoop() {
        List<QueryLogEntry> batch = new ArrayList<>(64);
        while (running.get() || !queue.isEmpty()) {
            try {
                QueryLogEntry first = queue.poll(200, TimeUnit.MILLISECONDS);
                if (first == null) {
                    if (store != null) {
                        store.flush();
                        maybePurge();
                    }
                    continue;
                }
                batch.add(first);
                queue.drainTo(batch, 63);
                if (store != null) {
                    for (QueryLogEntry entry : batch) {
                        writeOne(entry);
                    }
                    store.flush();
                }
                batch.clear();
            } catch (InterruptedException e) {
                if (!running.get()) {
                    break;
                }
                Thread.currentThread().interrupt();
                break;
            } catch (IOException e) {
                batch.clear();
            }
        }
    }

    /** 运行期周期清理：每小时由写线程触发一次过期文件删除（构造时已清理一次）。 */
    private void maybePurge() {
        long now = System.currentTimeMillis();
        if (now - lastPurgeEpochMs < PURGE_INTERVAL_MS) {
            return;
        }
        lastPurgeEpochMs = now;
        try {
            store.purge();
        } catch (IOException ignored) {
        }
    }

    private void writeOne(QueryLogEntry entry) {
        if (store == null) {
            return;
        }
        try {
            store.append(entry);
        } catch (IOException ignored) {
        }
    }

    private static final class HourBucket {
        private volatile long hour = Long.MIN_VALUE;
        private final LongAdder total = new LongAdder();
        private final LongAdder blocked = new LongAdder();
        private final LongAdder cached = new LongAdder();
        private final LongAdder nx = new LongAdder();
        private final Map<String, LongAdder> domains = new ConcurrentHashMap<>();
        private final Map<String, LongAdder> blockedDomains = new ConcurrentHashMap<>();

        void reset(long hourEpoch) {
            hour = Long.MIN_VALUE;
            total.reset();
            blocked.reset();
            cached.reset();
            nx.reset();
            domains.clear();
            blockedDomains.clear();
            hour = hourEpoch;
        }

        void record(QueryLogEntry entry) {
            total.increment();
            if (entry.blocked()) {
                blocked.increment();
                blockedDomains.computeIfAbsent(entry.qname(), k -> new LongAdder()).increment();
            }
            if (entry.fromCache()) {
                cached.increment();
            }
            if ("NXDOMAIN".equals(entry.rcode())) {
                nx.increment();
            }
            domains.computeIfAbsent(entry.qname(), k -> new LongAdder()).increment();
        }
    }
}