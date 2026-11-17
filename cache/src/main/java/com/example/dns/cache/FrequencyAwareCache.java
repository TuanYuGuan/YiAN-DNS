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

package com.example.dns.cache;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsResponse;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * 按域名访问频率动态调整 TTL 的 DnsCache 实现。
 * <ul>
 *   <li>动态倍率：mult(f)=2/3+(1.75-2/3)·f/(f+100)，f 为指数衰减的访问频次</li>
 *   <li>边界：ttlDyn=round(ttlBase·mult) → clamp[10,86400] → 用户 min/max</li>
 *   <li>负缓存：NXDOMAIN 固定 negativeTtl，只做 clamp 与 max 截断，不被 min 提升</li>
 *   <li>过期：单调时钟惰性删除；频率表回收只在 put 路径执行</li>
 *   <li>淘汰：容量超限时随机采样 5 条，淘汰衰减访问分数最低者，不做全表排序</li>
 *   <li>并发：频率用 AtomicReference+CAS 无锁更新；同 key 加载用 CompletableFuture 去重</li>
 * </ul>
 */
public final class FrequencyAwareCache implements DnsCache {

    /** 上游未返回 TTL 时的默认值，与 CaffeineDnsCache 保持一致。 */
    public static final long DEFAULT_TTL_SECONDS = 300;

    /** NXDOMAIN 负缓存默认 TTL，与前端默认值一致。 */
    public static final long DEFAULT_NEGATIVE_TTL_SECONDS = 60;

    /** 淘汰采样数量：5 条在命中率与开销之间折中。 */
    public static final int SAMPLE_K = 5;

    /** 频率半饱和点默认值，标定依据见 FrequencyCalculator.DEFAULT_K。 */
    public static final int DEFAULT_FREQUENCY_K = FrequencyCalculator.DEFAULT_K;

    /** 频次衰减半衰期 300s：5 分钟内热度减半，避免历史访问永久抬高 TTL。 */
    public static final long DEFAULT_DECAY_HALF_LIFE_SECONDS = 300;

    /** 用户边界绝对值上限 604800s（7 天），与前端 TTL 控件上限一致。 */
    public static final long MAX_USER_TTL_SECONDS = 604_800;

    /** 同 key 等待回源的上限：5s 与 DNS 上游超时量级一致，防止无限阻塞。 */
    public static final long LOAD_TIMEOUT_SECONDS = 5;

    private static final long NANOS_PER_SECOND = 1_000_000_000L;

    private static final System.Logger LOG =
            System.getLogger(FrequencyAwareCache.class.getName());

    private static final double DECAY_LAMBDA =
            Math.log(2.0) / DEFAULT_DECAY_HALF_LIFE_SECONDS;

    private final ConcurrentHashMap<String, FrequencyCacheEntry> store = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, FrequencyState> frequencyTable =
            new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, CompletableFuture<DnsResponse>> inFlight =
            new ConcurrentHashMap<>();

    private final LongAdder hits = new LongAdder();
    private final LongAdder misses = new LongAdder();
    private final LongAdder evictions = new LongAdder();

    private final int maxEntries;
    private final long defaultTtlSeconds;
    private final long negativeTtlSeconds;
    private final long minCacheTime;
    private final long maxCacheTime;
    private final int frequencyK;
    private final boolean dynamicEnabled;
    private final LongSupplier clockNanos;

    public FrequencyAwareCache(int maxEntries, long defaultTtlSeconds, long negativeTtlSeconds,
                               long minCacheTime, long maxCacheTime) {
        this(maxEntries, defaultTtlSeconds, negativeTtlSeconds, minCacheTime, maxCacheTime,
                DEFAULT_FREQUENCY_K, System::nanoTime);
    }

    FrequencyAwareCache(int maxEntries, long defaultTtlSeconds, long negativeTtlSeconds,
                        long minCacheTime, long maxCacheTime, int frequencyK,
                        LongSupplier clockNanos) {
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries 必须为正数");
        }
        if (frequencyK <= 0) {
            throw new IllegalArgumentException("frequencyK 必须为正数");
        }
        this.clockNanos = Objects.requireNonNull(clockNanos, "clockNanos");
        this.maxEntries = maxEntries;
        this.defaultTtlSeconds = defaultTtlSeconds > 0
                ? defaultTtlSeconds : DEFAULT_TTL_SECONDS;
        this.negativeTtlSeconds = negativeTtlSeconds > 0
                ? negativeTtlSeconds : DEFAULT_NEGATIVE_TTL_SECONDS;
        this.minCacheTime = clampUserTtl(minCacheTime);
        this.maxCacheTime = clampUserTtl(maxCacheTime);
        this.frequencyK = frequencyK;
        this.dynamicEnabled = FrequencyCalculator.dynamicEnabled(this.minCacheTime,
                this.maxCacheTime);
        if (!dynamicEnabled) {
            LOG.log(System.Logger.Level.WARNING,
                    "频率动态 TTL 浮动已关闭：minCacheTime=" + this.minCacheTime
                            + "s, maxCacheTime=" + this.maxCacheTime
                            + "s（要求 min=0 或 >=30、max=0 或 <=86400、且 min<=max）");
        }
    }

    @Override
    public DnsResponse get(String key) {
        if (key == null) {
            misses.increment();
            return null;
        }
        long now = clockNanos.getAsLong();
        FrequencyCacheEntry entry = lookupAlive(key, now);
        if (entry == null) {
            misses.increment();
            recordFrequency(key, now);
            return null;
        }
        return recordHit(entry, key, now);
    }

    @Override
    public void put(String key, DnsResponse response, long ttlSeconds) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(response, "response");
        long now = clockNanos.getAsLong();
        long ttl = resolveTtlSeconds(key, response, ttlSeconds, now);
        long expiresAt = now + ttl * NANOS_PER_SECOND;
        store.compute(key, (k, old) -> new FrequencyCacheEntry(
                response, expiresAt, old == null ? 0.0 : old.accessScore()));
        pruneFrequencyTableIfNeeded();
        enforceCapacity(now);
    }

    @Override
    public void evict(String key) {
        if (key != null) {
            store.remove(key);
        }
    }

    @Override
    public void clear() {
        store.clear();
        frequencyTable.clear();
        inFlight.clear();
    }

    @Override
    public long size() {
        return store.size();
    }

    @Override
    public CacheStatsSnapshot stats() {
        return new CacheStatsSnapshot(hits.sum(), misses.sum(), evictions.sum(), store.size());
    }

    /**
     * 同 key 并发回源去重：未命中时只允许一个加载者执行 loader，其余调用者等待同一结果。
     * misses 与频率只在 loader 成功返回后记录，失败请求不污染热度。
     */
    public DnsResponse getOrLoad(String key, long ttlSecondsHint, Supplier<DnsResponse> loader) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(loader, "loader");
        long now = clockNanos.getAsLong();
        FrequencyCacheEntry cached = lookupAlive(key, now);
        if (cached != null) {
            return recordHit(cached, key, now);
        }
        CompletableFuture<DnsResponse> mine = new CompletableFuture<>();
        CompletableFuture<DnsResponse> existing = inFlight.putIfAbsent(key, mine);
        if (existing != null) {
            return awaitLoad(existing);
        }
        try {
            long checkNow = clockNanos.getAsLong();
            FrequencyCacheEntry again = lookupAlive(key, checkNow);
            if (again != null) {
                DnsResponse hit = recordHit(again, key, checkNow);
                mine.complete(hit);
                return hit;
            }
            DnsResponse loaded = loader.get();
            if (loaded != null) {
                long successNow = clockNanos.getAsLong();
                misses.increment();
                recordFrequency(key, successNow);
                put(key, loaded, ttlSecondsHint);
            }
            mine.complete(loaded);
            return loaded;
        } catch (RuntimeException | Error e) {
            mine.completeExceptionally(e);
            throw e;
        } finally {
            inFlight.remove(key, mine);
        }
    }

    private DnsResponse awaitLoad(CompletableFuture<DnsResponse> future) {
        try {
            return future.copy()
                    .orTimeout(LOAD_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                    .join();
        } catch (CompletionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException runtime) {
                throw runtime;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw e;
        }
    }

    private FrequencyCacheEntry lookupAlive(String key, long nowNanos) {
        FrequencyCacheEntry entry = store.get(key);
        if (entry == null) {
            return null;
        }
        if (entry.isExpired(nowNanos)) {
            store.remove(key, entry);
            return null;
        }
        return entry;
    }

    private DnsResponse recordHit(FrequencyCacheEntry entry, String key, long nowNanos) {
        entry.recordAccess();
        hits.increment();
        recordFrequency(key, nowNanos);
        return entry.response();
    }

    private long resolveTtlSeconds(String key, DnsResponse response, long ttlSecondsHint,
                                   long nowNanos) {
        if (response.rcode() == DnsErrorCode.NXDOMAIN) {
            long negative = FrequencyCalculator.clampToSafeBounds(negativeTtlSeconds);
            if (maxCacheTime > 0) {
                negative = Math.min(negative, maxCacheTime);
            }
            return FrequencyCalculator.clampToSafeBounds(negative);
        }
        long base = ttlSecondsHint > 0 ? ttlSecondsHint : defaultTtlSeconds;
        if (!dynamicEnabled) {
            return FrequencyCalculator.traditionalTtlSeconds(base, minCacheTime, maxCacheTime);
        }
        long dynamic = FrequencyCalculator.dynamicTtlSeconds(
                base, frequencyAt(key, nowNanos), frequencyK);
        return FrequencyCalculator.applyUserBounds(dynamic, minCacheTime, maxCacheTime);
    }

    private void recordFrequency(String key, long nowNanos) {
        frequencyTable.computeIfAbsent(key, k -> new FrequencyState()).record(nowNanos);
    }

    private double frequencyAt(String key, long nowNanos) {
        FrequencyState state = frequencyTable.get(key);
        return state == null ? 0.0 : state.valueAt(nowNanos);
    }

    /** 仅在 put 路径调用：批量回收到 maxEntries 的 75%，避免每次只删一个造成震荡。 */
    private void pruneFrequencyTableIfNeeded() {
        int size = frequencyTable.size();
        if (size <= maxEntries) {
            return;
        }
        int target = maxEntries - Math.max(1, maxEntries / 4);
        int removeCount = size - target;
        int skip = ThreadLocalRandom.current().nextInt(size);
        Iterator<String> it = frequencyTable.keySet().iterator();
        for (int i = 0; i < skip && it.hasNext(); i++) {
            it.next();
        }
        while (removeCount > 0 && it.hasNext()) {
            it.next();
            it.remove();
            removeCount--;
        }
    }

    /** 容量超限：水塘抽样 SAMPLE_K 条（O(n) 时间、O(1) 额外空间），不做排序。 */
    private List<Map.Entry<String, FrequencyCacheEntry>> sampleEntries() {
        List<Map.Entry<String, FrequencyCacheEntry>> sample = new ArrayList<>(SAMPLE_K);
        Iterator<Map.Entry<String, FrequencyCacheEntry>> it = store.entrySet().iterator();
        int seen = 0;
        while (it.hasNext()) {
            Map.Entry<String, FrequencyCacheEntry> candidate = it.next();
            seen++;
            if (sample.size() < SAMPLE_K) {
                sample.add(candidate);
            } else {
                int index = ThreadLocalRandom.current().nextInt(seen);
                if (index < SAMPLE_K) {
                    sample.set(index, candidate);
                }
            }
        }
        return sample;
    }

    private void enforceCapacity(long nowNanos) {
        int attempts = 0;
        int maxAttempts = SAMPLE_K * 4;
        while (store.size() > maxEntries && attempts < maxAttempts) {
            attempts++;
            List<Map.Entry<String, FrequencyCacheEntry>> sample = sampleEntries();
            if (sample.isEmpty()) {
                return;
            }
            for (Map.Entry<String, FrequencyCacheEntry> candidate : sample) {
                if (candidate.getValue().isExpired(nowNanos)) {
                    store.remove(candidate.getKey(), candidate.getValue());
                }
            }
            if (store.size() <= maxEntries) {
                return;
            }
            Map.Entry<String, FrequencyCacheEntry> victim = null;
            double lowest = Double.MAX_VALUE;
            for (Map.Entry<String, FrequencyCacheEntry> candidate : sample) {
                FrequencyCacheEntry current = store.get(candidate.getKey());
                if (current == null) {
                    continue;
                }
                if (current.accessScore() < lowest) {
                    lowest = current.accessScore();
                    victim = Map.entry(candidate.getKey(), current);
                }
            }
            if (victim == null) {
                return;
            }
            if (store.remove(victim.getKey(), victim.getValue())) {
                evictions.increment();
            } else {
                Thread.onSpinWait();
            }
        }
    }

    private static long clampUserTtl(long seconds) {
        return Math.min(MAX_USER_TTL_SECONDS, Math.max(0L, seconds));
    }

    long computeTtlSeconds(String key, DnsResponse response, long ttlSecondsHint) {
        return resolveTtlSeconds(key, response, ttlSecondsHint, clockNanos.getAsLong());
    }

    boolean dynamicEnabled() {
        return dynamicEnabled;
    }

    double frequencyOf(String key) {
        return frequencyAt(key, clockNanos.getAsLong());
    }

    long accessCountOf(String key) {
        FrequencyCacheEntry entry = store.get(key);
        return entry == null ? -1L : entry.accessCount();
    }

    double accessScoreOf(String key) {
        FrequencyCacheEntry entry = store.get(key);
        return entry == null ? -1.0 : entry.accessScore();
    }

    void seedFrequency(String key, double value) {
        frequencyTable.computeIfAbsent(key, k -> new FrequencyState())
                .seed(value, clockNanos.getAsLong());
    }

    /** 无锁频率状态：AtomicReference 指向不可变 FrequencyData，CAS 循环完成衰减与累加。 */
    private static final class FrequencyState {

        private record FrequencyData(double value, long lastAccessNanos) {
        }

        private final AtomicReference<FrequencyData> data = new AtomicReference<>();

        void record(long nowNanos) {
            while (true) {
                FrequencyData current = data.get();
                long effectiveNow = current == null
                        ? nowNanos
                        : Math.max(nowNanos, current.lastAccessNanos());
                double decayed = decayedValue(current, effectiveNow);
                FrequencyData next = new FrequencyData(decayed + 1.0, effectiveNow);
                if (data.compareAndSet(current, next)) {
                    return;
                }
            }
        }

        double valueAt(long nowNanos) {
            return decayedValue(data.get(), nowNanos);
        }

        void seed(double newValue, long nowNanos) {
            data.set(new FrequencyData(Math.max(0.0, newValue), nowNanos));
        }

        private static double decayedValue(FrequencyData current, long nowNanos) {
            if (current == null) {
                return 0.0;
            }
            long elapsedNanos = Math.max(0L, nowNanos - current.lastAccessNanos());
            double elapsedSeconds = elapsedNanos / (double) NANOS_PER_SECOND;
            return current.value() * Math.exp(-DECAY_LAMBDA * elapsedSeconds);
        }
    }
}