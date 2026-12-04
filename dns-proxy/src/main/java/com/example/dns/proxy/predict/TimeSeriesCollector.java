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

package com.example.dns.proxy.predict;

import java.util.Map;
import java.util.TreeMap;
import java.util.function.LongSupplier;

/**
 * 按小时采样的流量时序收集器（任务 2）。
 *
 * <p><b>环形缓冲</b>：容量 168（= 7 天 × 24 小时），槽位存 {@code (epoch小时桶, 总解析次数)}；
 * 桶号恒为正（1970 年后），0 作空槽哨兵。写入方只有采样线程一个，锁只发生在
 * 后台线程群（采样/预测/学习/管理 API）之间——DNS 查询热路径零接触，
 * 热路径的解析计数仍然只走 {@code PerformanceMetrics.recordQuery()} 无锁长链。</p>
 *
 * <p><b>惰性计算（需求原口径）</b>：不在整点瞬间抢跑，而是每秒把
 * {@code dns.query.total} 累计计数差分入秒级环；当墙钟越过下一个小时时，
 * 上一开放小时封口写入环形缓冲并触发特征提取/预测联动。</p>
 *
 * <p><b>重启回灌</b>：SQLite 中每个落库的小时桶都是历史进程完整封账的值
 * （半小时数据从不入库），因此直接回灌环形缓冲；唯一例外是"当前开放小时"——
 * 库中若有本小时行说明它其实是上一周期已封口的尾段，把它作为 {@code openHourAccum}
 * 基线回填而不是当完整小时处理，避免覆盖写坏。</p>
 *
 * <p><b>低谷判定数据源</b>：秒级差分环（容量 600 秒）供 {@link #averageQps(int)} 计算
 * 最近 N 秒平均 QPS，{@link MlpRetrainingScheduler} 每秒轮询它做低负载/高负载迟滞判断。</p>
 */
public final class TimeSeriesCollector {

    /** 小时环形缓冲容量：7 天。 */
    public static final int RING_CAPACITY = 168;
    /** 毫秒/小时。 */
    public static final long HOUR_MILLIS = 3_600_000L;
    /** 秒级差分环容量：10 分钟（覆盖 5 分钟低谷窗口 + 余量）。 */
    public static final int SECOND_RING = 600;
    /** 完整一周历史所需的连续小时数（周周期特征可用性的门槛）。 */
    public static final int WEEK_SPAN_HOURS = RING_CAPACITY;

    /** 小时数据缺失哨兵：{@link FeatureExtractor.HourLookup} 契约，0 是合法的零流量。 */
    private static final long MISSING = -1L;

    /**
     * 整点封账事件监听（装配层用 {@link TrafficPredictionService} 注册）：
     * 在采集器锁外触发，实现方负责对该开放小时做下一小时推理。
     */
    public interface HourSealedListener {
        /**
         * @param sealedHour  被封口的 epoch 小时桶
         * @param sealedCount 该小时总解析次数（含重启前从库回填的基线）
         * @param openHour    新开启的 epoch 小时桶
         * @param openTotal   新小时已累计的解析次数（跨到本小时才产生的增量）
         */
        void onHourSealed(long sealedHour, long sealedCount, long openHour, long openTotal);
    }

    private final LongSupplier totalQueriesSupplier;
    private final LongSupplier epochMillisSupplier;
    private final long openGraceMs;

    /** 持久化端口（volatile：装配晚于构造，仅封口线程读取）。 */
    private volatile PredictionStore store = PredictionStore.NOOP;
    /** 封账联动监听（volatile：装配期写入，封口线程读取）。 */
    private volatile HourSealedListener hourListener;

    private final long[] ringCounts = new long[RING_CAPACITY];
    private final long[] ringBuckets = new long[RING_CAPACITY];
    private final long[] secondCounts = new long[SECOND_RING];

    private long openHour;
    private long openHourAccum;
    private long lastTotal = Long.MIN_VALUE;
    private long lastSampleSecond = Long.MIN_VALUE;
    /** 首个有效增量秒（建树下一秒）：建树拍无差分，不计入 QPS 窗口分母。 */
    private long firstDeltaSecond = Long.MIN_VALUE;
    private double lastQps;
    private boolean running;
    private Thread sampler;

    /**
     * @param totalQueriesSupplier 累计解析次数源（生产注入 {@code dns.query.total} 计数读口）
     * @param epochMillisSupplier  墙钟毫秒源（测试注入可控时钟）
     * @param openGraceMs          开放小时宽限：整点后小于该毫秒数仍视为上一小时未封口，
     *                             消除"采样点与整点同毫秒"的边界竞态（0=严格对齐）
     */
    public TimeSeriesCollector(LongSupplier totalQueriesSupplier,
                               LongSupplier epochMillisSupplier,
                               long openGraceMs) {
        if (totalQueriesSupplier == null || epochMillisSupplier == null) {
            throw new IllegalArgumentException("suppliers are required");
        }
        this.totalQueriesSupplier = totalQueriesSupplier;
        this.epochMillisSupplier = epochMillisSupplier;
        this.openGraceMs = Math.max(0L, openGraceMs);
    }

    /** 装配期写入持久化端口（null 恢复 NOOP 纯内存）。 */
    public void setPredictionStore(PredictionStore store) {
        this.store = store == null ? PredictionStore.NOOP : store;
    }

    /** 装配期写入封账联动监听（{@link TrafficPredictionService} 构造时注册自身）。 */
    public void setHourSealedListener(HourSealedListener listener) {
        this.hourListener = listener;
    }

    /** 启动采样循环（后台单虚拟线程）。 */
    public synchronized void start() {
        if (running) {
            return;
        }
        running = true;
        openHour = wallHour(epochMillisSupplier.getAsLong());
        sampler = Thread.ofVirtual().name("traffic-hour-collector").start(this::runSampler);
    }

    /** 停止采样循环（幂等，join 超时不阻塞关闭流程）。 */
    public synchronized void close() {
        this.running = false;
        Thread thread = sampler;
        sampler = null;
        if (thread != null) {
            thread.interrupt();
            try {
                thread.join(3_000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /**
     * 重启 seed：把库中最近窗口的小时流量回灌环形缓冲。
     * 历史封口桶直接写入；等于当前开放小时的桶改作 {@code openHourAccum} 基线
     * （防止"进程外已封口、进程内正开放"的双重计数互相覆盖）。
     */
    public synchronized void seedFromDb(Map<Long, Long> rows, long nowMs) {
        if (rows == null || rows.isEmpty()) {
            return;
        }
        long currentHour = wallHour(nowMs);
        // TreeMap 升序保证同一环槽被新旧桶先后命中时，最终留下的是最新桶
        Map<Long, Long> sorted = new TreeMap<>(rows);
        int seeded = 0;
        for (Map.Entry<Long, Long> entry : sorted.entrySet()) {
            long bucket = entry.getKey();
            long count = entry.getValue();
            if (bucket <= 0 || count < 0) {
                continue;
            }
            if (bucket == currentHour) {
                openHour = currentHour;
                openHourAccum = Math.max(openHourAccum, count);
                continue;
            }
            if (bucket > currentHour) {
                // 时钟偏斜/未来数据：忽略
                continue;
            }
            int slot = slot(bucket);
            if (ringBuckets[slot] == 0 || bucket > ringBuckets[slot]) {
                ringBuckets[slot] = bucket;
                ringCounts[slot] = count;
                seeded++;
            }
        }
        if (seeded > 0) {
            System.out.println("[INFO] 小时流量环形缓冲已从 SQLite 回灌 " + seeded + " 个完整小时");
        }
    }

    /** 外部直接登记某个完整小时的计数（bootstrap/管理端回填/测试注入）。 */
    public synchronized void recordHour(long hourEpoch, long count) {
        if (hourEpoch <= 0 || count < 0) {
            return;
        }
        int slot = slot(hourEpoch);
        ringBuckets[slot] = hourEpoch;
        ringCounts[slot] = Math.max(count, 0L);
    }

    /** 只读小时视图适配器（特征提取入口）。 */
    public FeatureExtractor.HourLookup lookup() {
        return this::countOrNull;
    }

    /** 指定小时桶的总解析次数；缺失返回 -1（哨兵契约）。 */
    private long countOrNull(long hourEpoch) {
        return synchronizedCountAt(hourEpoch);
    }

    /** 指定小时桶的总解析次数；缺失返回 -1。 */
    public synchronized long countAt(long hourEpoch) {
        return synchronizedCountAt(hourEpoch);
    }

    private long synchronizedCountAt(long hourEpoch) {
        if (hourEpoch == openHour) {
            return openHourAccum;
        }
        int slot = slot(hourEpoch);
        return ringBuckets[slot] == hourEpoch ? ringCounts[slot] : MISSING;
    }

    /** 环形缓冲内已封口小时的最大解析量（warning 基准之一；无数据时 0）。 */
    public synchronized long maxSealedCount() {
        long max = 0L;
        for (int i = 0; i < RING_CAPACITY; i++) {
            if (ringBuckets[i] != 0 && ringCounts[i] > max) {
                max = ringCounts[i];
            }
        }
        if (openHour != 0 && openHourAccum > max) {
            max = openHourAccum;
        }
        return max;
    }

    /**
     * 从环内最大已封口小时往回数出的连续有效小时数（冷启动判定口径）。
     * 基准取环内数据本身而非开放小时字段：纯 seed/回灌阶段采样线程尚未启动，
     * 连续性以"已落袋的封口桶"为准，与 {@link #recordHour}/{@link #seedFromDb} 注入顺序解耦。
     */
    public synchronized int sealedCompleteHours() {
        long maxBucket = 0L;
        for (int i = 0; i < RING_CAPACITY; i++) {
            if (ringBuckets[i] != 0 && ringBuckets[i] > maxBucket) {
                maxBucket = ringBuckets[i];
            }
        }
        if (maxBucket == 0L) {
            return 0;
        }
        int streak = 0;
        for (long hour = maxBucket; streak < RING_CAPACITY; hour--) {
            int slot = slot(hour);
            if (ringBuckets[slot] != hour) {
                break;
            }
            streak++;
        }
        return streak;
    }

    /** 周周期特征可用性：连续有效历史 ≥ 7 整天（冷启动降级门槛）。 */
    public boolean weekHistoryAvailable() {
        return sealedCompleteHours() >= WEEK_SPAN_HOURS;
    }

    /** 最近 windowSeconds 秒平均 QPS（低谷/高峰判定入口；建树秒不计入分母）。 */
    public double averageQps(int windowSeconds) {
        int window = Math.min(Math.max(windowSeconds, 1), SECOND_RING);
        long nowSecond = epochMillisSupplier.getAsLong() / 1_000L;
        long sum = 0L;
        int slots = 0;
        for (int i = 0; i < window; i++) {
            long second = nowSecond - i;
            if (second > lastSampleSecond || second < firstDeltaSecond) {
                continue;
            }
            sum += secondCounts[slotInt(second, SECOND_RING)];
            slots++;
        }
        return slots == 0 ? 0.0 : (double) sum / slots;
    }

    /** 当前正在累计的小时桶。 */
    public synchronized long currentOpenHour() {
        return openHour;
    }

    /** 当前开放小时已累计解析次数。 */
    public synchronized long currentOpenHourTotal() {
        return openHourAccum;
    }

    /** 最近一次采样得出的秒级 QPS（差分口径，供诊断/测试）。 */
    public double lastSampledQps() {
        return lastQps;
    }

    /** 采样主体：每秒读一次累计计数做差分，跨小时即封账。 */
    private void runSampler() {
        while (running) {
            long nowMs;
            long total;
            try {
                Thread.sleep(1_000L);
                nowMs = epochMillisSupplier.getAsLong();
                total = totalQueriesSupplier.getAsLong();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (RuntimeException e) {
                System.err.println("[WARN] 小时流量采样读计数失败（跳过本轮）: " + e.getMessage());
                continue;
            }
            try {
                tick(nowMs, total);
            } catch (RuntimeException | Error e) {
                System.err.println("[WARN] 小时流量采样异常（采样线程存活）: " + e);
            }
        }
    }

    /**
     * 单轮采样（package 可见供测试直接驱动）。写环在锁内完成；
     * 封账联动（{@code store.saveHourTraffic} 落库 + {@link HourSealedListener} 预测）
     * 放到锁外触发，存储异常吞掉降级，绝不打断采样心跳。
     */
    void tick(long nowMs, long totalNow) {
        long sealedHour = 0L;
        long sealedCount = 0L;
        long freshOpenHour = 0L;
        long freshOpenTotal = 0L;
        boolean sealed = false;
        long secondNow = nowMs / 1_000L;
        synchronized (this) {
            if (lastSampleSecond == Long.MIN_VALUE) {
                // 首采样点只建树，无差分；该秒不进 QPS 窗口分母
                lastTotal = totalNow;
                lastSampleSecond = secondNow;
                firstDeltaSecond = secondNow + 1;
                secondCounts[slotInt(secondNow, SECOND_RING)] = 0L;
                lastQps = 0.0;
                return;
            }
            if (secondNow <= lastSampleSecond) {
                // 测试可多次 tick 同时钟：按同秒累加处理，避免负窗
                return;
            }
            long delta = totalNow - lastTotal;
            lastTotal = totalNow;
            // 采样间隙清零（线程停顿/重启暂停）：跳过秒的环槽可能残留 600s 前旧值，
            // 不作废会虚增/虚降 QPS 窗口，直接扭曲低谷/高峰判定——间隙按 0 增量处理
            long staleStart = secondNow
                    - Math.min(secondNow - lastSampleSecond - 1L, SECOND_RING - 1L);
            for (long s = staleStart; s < secondNow; s++) {
                secondCounts[slotInt(s, SECOND_RING)] = 0L;
            }
            if (delta < 0) {
                // 管理端清除统计使累计计数归零：本秒增量按 0 计，小时量只减不虚构
                delta = 0L;
                lastSampleSecond = secondNow;
                secondCounts[slotInt(secondNow, SECOND_RING)] = 0L;
                lastQps = 0.0;
            } else {
                lastSampleSecond = secondNow;
                secondCounts[slotInt(secondNow, SECOND_RING)] = delta;
                lastQps = delta;
            }

            long hourNow = wallHour(nowMs - openGraceMs);
            if (openHour == 0L) {
                openHour = hourNow;
                openHourAccum = delta;
                return;
            }
            if (hourNow == openHour) {
                openHourAccum += delta;
                return;
            }
            if (hourNow < openHour) {
                // 时钟回拨（罕见）：跟随回拨后的开放小时重新计数，不回滚历史环
                openHour = hourNow;
                openHourAccum = delta;
                return;
            }
            // 正常跨整点：封口 openHour；中间跳过的空档小时（如停机）不伪造 0 记录
            sealedHour = openHour;
            sealedCount = openHourAccum;
            int slot = slot(sealedHour);
            ringBuckets[slot] = sealedHour;
            ringCounts[slot] = sealedCount;
            openHour = hourNow;
            openHourAccum = delta;
            freshOpenHour = hourNow;
            freshOpenTotal = delta;
            sealed = true;
        }
        if (sealed) {
            try {
                store.saveHourTraffic(sealedHour, sealedCount);
            } catch (RuntimeException e) {
                System.err.println("[WARN] 小时流量落库失败（环形缓冲仍有效）: " + e.getMessage());
            }
            HourSealedListener listener = hourListener;
            if (listener != null) {
                try {
                    listener.onHourSealed(sealedHour, sealedCount, freshOpenHour, freshOpenTotal);
                } catch (RuntimeException e) {
                    System.err.println("[WARN] 封账联动预测失败（下小时自愈）: " + e.getMessage());
                }
            }
        }
    }

    /** 墙钟 epoch 小时桶。 */
    private static long wallHour(long nowMs) {
        return nowMs / HOUR_MILLIS;
    }

    private static int slot(long hourEpoch) {
        return (int) Math.floorMod(hourEpoch, RING_CAPACITY);
    }

    private static int slotInt(long value, int capacity) {
        return (int) Math.floorMod(value, capacity);
    }

}