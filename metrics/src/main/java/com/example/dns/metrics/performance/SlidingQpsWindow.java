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

package com.example.dns.metrics.performance;

import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;

/**
 * 秒级环形缓冲：统计查询量，同时支撑三个口径：
 * <ul>
 *   <li>最近 1 小时最高 1 分钟窗口平均 QPS（峰值卡片的窗口诊断口径）；</li>
 *   <li>启动至今最高 1 分钟窗口平均 QPS（峰值卡片主值，单调不减）；</li>
 *   <li>最近 12 小时每秒查询量（首页 QPS 历史曲线）。</li>
 * </ul>
 *
 * <p>热路径每秒一个槽，槽内使用 LongAdder，跨秒时 CAS 替换槽对象，
 * 查询线程之间没有锁竞争。读取 12 小时历史只发生在管理接口（默认 30 秒一次），
 * 不进入 DNS 查询线程。</p>
 */
public final class SlidingQpsWindow {

    public static final int PEAK_WINDOW_SECONDS = 3600;
    public static final int MINUTE_SECONDS = 60;
    /** 首页历史曲线窗口：12 小时。 */
    public static final int HISTORY_SECONDS = 12 * 3600;
    private static final int SLOT_COUNT = HISTORY_SECONDS;

    private final AtomicReferenceArray<SecondCounter> slots = new AtomicReferenceArray<>(SLOT_COUNT);
    private final LongSupplier nanoClock;
    // 启动至今最高 60 秒窗口计数：环形缓冲滑出的旧峰值由它永久保留，卡片主值只升不降
    private final AtomicLong lifetimePeakCount = new AtomicLong();

    public SlidingQpsWindow() {
        this(System::nanoTime);
    }

    public SlidingQpsWindow(LongSupplier nanoClock) {
        this.nanoClock = nanoClock;
        long staleSecond = Long.MIN_VALUE;
        for (int i = 0; i < SLOT_COUNT; i++) {
            slots.set(i, new SecondCounter(staleSecond));
        }
    }

    /**
     * 记录一次查询（进入网关处理链即计数）。
     *
     * @return 查询入口秒；失败统计必须使用同一个秒，保证分子与分母同窗口
     */
    public long recordQuery() {
        long second = currentSecond();
        int index = Math.floorMod(second, SLOT_COUNT);
        for (int attempt = 0; attempt < 2; attempt++) {
            SecondCounter slot = slots.get(index);
            if (slot.second == second) {
                slot.count.increment();
                return second;
            }
            if (slot.second < second) {
                SecondCounter fresh = new SecondCounter(second);
                if (slots.compareAndSet(index, slot, fresh)) {
                    fresh.count.increment();
                    return second;
                }
            }
        }
        // 极端跨秒竞争下计数可能被丢弃，但入口秒仍返回给失败统计使用。
        return second;
    }

    /** 最近 {@code seconds} 秒内的查询总数（含当前秒）。 */
    public long totalInLastSeconds(int seconds) {
        return totalInLastSeconds(seconds, currentSecond());
    }

    /**
     * 最近 {@code seconds} 秒内的查询总数，使用调用方给定的快照时间基准。
     * 供 {@link PerformanceMetrics#snapshot()} 保证分母与失败统计读取同一个窗口。
     */
    public long totalInLastSeconds(int seconds, long nowSecond) {
        int window = Math.min(seconds, HISTORY_SECONDS);
        long from = nowSecond - window + 1;
        long sum = 0L;
        for (long second = from; second <= nowSecond; second++) {
            sum += slotCount(second);
        }
        return sum;
    }

    /**
     * 最近 1 小时内最高 1 分钟滑动窗口的平均 QPS。
     *
     * <p>窗口按 60 秒为单位向历史平移，最多 60 个窗口；每个窗口由 60 个秒槽累加后除以 60。
     * 虽然底层环形缓冲扩展到 12 小时，峰值计算仍只遍历最近 1 小时，语义不变。</p>
     */
    public double peakMinuteQps() {
        return peakMinuteQps(currentSecond());
    }

    /** 使用指定快照时间基准计算峰值 QPS。 */
    public double peakMinuteQps(long nowSecond) {
        long bestCount = 0L;
        for (int offset = 0; offset < PEAK_WINDOW_SECONDS; offset += MINUTE_SECONDS) {
            long windowEnd = nowSecond - offset;
            long windowStart = windowEnd - MINUTE_SECONDS + 1;
            long sum = 0L;
            for (long second = windowStart; second <= windowEnd; second++) {
                sum += slotCount(second);
            }
            if (sum > bestCount) {
                bestCount = sum;
            }
        }
        return bestCount / (double) MINUTE_SECONDS;
    }

    /**
     * 启动至今最高 1 分钟窗口平均 QPS（首页峰值卡片主值，单调不减、永不下降）。
     *
     * <p>每次读取扫描整个 12 小时环形缓冲求当前可见历史峰值，再与
     * {@link #lifetimePeakCount} CAS 取 max——缓冲滑出的旧峰值由计数器永久保留。
     * 窗口口径与 {@link #peakMinuteQps(long)} 一致（固定 60 秒，不跨口径），
     * 因此该值恒大于等于任意小时折线点与 1 小时窗口峰值。</p>
     *
     * @param nowSecond 快照基准单调秒
     */
    public double lifetimePeakQps(long nowSecond) {
        long best = maxWindowCount(nowSecond, HISTORY_SECONDS, MINUTE_SECONDS);
        long previous;
        do {
            previous = lifetimePeakCount.get();
            if (best <= previous) {
                break;
            }
        } while (!lifetimePeakCount.compareAndSet(previous, best));
        return lifetimePeakCount.get() / (double) MINUTE_SECONDS;
    }

    /**
     * 时间跨度内按 1 秒平移的最高 {@code windowLen} 秒窗口计数（增量滑动窗口，O(span)）。
     *
     * <p>跨度不足一个窗口时返回 0（调用方跨度恒 ≥ 窗口长度，此分支仅作防御）。</p>
     */
    private long maxWindowCount(long nowSecond, int spanSeconds, int windowLen) {
        long from = nowSecond - spanSeconds + 1L;
        long firstEnd = from + windowLen - 1L;
        if (windowLen <= 0 || firstEnd > nowSecond) {
            return 0L;
        }
        long sum = 0L;
        for (long second = from; second <= firstEnd; second++) {
            sum += slotCount(second);
        }
        long best = sum;
        for (long second = firstEnd + 1L; second <= nowSecond; second++) {
            sum += slotCount(second) - slotCount(second - windowLen);
            if (sum > best) {
                best = sum;
            }
        }
        return best;
    }

    /**
     * 最近 {@code hours} 个小时的“单小时峰值 QPS”：该小时内最高 60 秒滑动窗口的平均 QPS。
     *
     * <p>每个小时点只在该小时边界内取窗口，<b>不跨小时、不是跨小时累加和</b>——
     * 与首页小时折线“单小时指标”的语义一致。墙钟小时起点通过 {@code nowEpochSecond}
     * 折算到单调秒槽（假设两时钟同速率，与 {@link #perSecondHistory} 的时间轴映射同法）；
     * 当前小时数据不足 60 秒时按已有秒数收缩窗口，不会读到未来秒。</p>
     *
     * @param nowSecond       单调时钟秒（快照基准）
     * @param nowEpochSecond  墙钟秒（小时对齐基准）
     * @param hours           小时点数
     * @return 按时间升序的每小时峰值 QPS，长度 = hours
     */
    public double[] hourlyPeakQps(long nowSecond, long nowEpochSecond, int hours) {
        double[] result = new double[Math.max(hours, 0)];
        if (hours <= 0) {
            return result;
        }
        long currentHour = nowEpochSecond / 3_600L;
        for (int i = 0; i < hours; i++) {
            long hour = currentHour - (hours - 1 - i);
            long hourStartEpoch = hour * 3_600L;
            // 墙钟小时起点 → 单调秒：两时钟同速率，用“距现在的墙钟秒数”换算偏移
            long hourStartMono = nowSecond - (nowEpochSecond - hourStartEpoch);
            long hourEndMono = Math.min(hourStartMono + 3_599L, nowSecond);
            if (hourEndMono < hourStartMono) {
                result[i] = 0.0;
                continue;
            }
            // 当前小时不足 60 秒时收缩窗口；历史完整小时恒为 60 秒窗口
            int windowLen = (int) Math.min(MINUTE_SECONDS, hourEndMono - hourStartMono + 1L);
            long sum = 0L;
            for (long second = hourStartMono; second < hourStartMono + windowLen; second++) {
                sum += slotCount(second);
            }
            long best = sum;
            // 窗口按 1 秒平移，增量更新窗口和：O(每小时 3600) 而非 O(3600×60)
            for (long second = hourStartMono + 1; second + windowLen - 1 <= hourEndMono; second++) {
                sum += slotCount(second + windowLen - 1) - slotCount(second - 1);
                if (sum > best) {
                    best = sum;
                }
            }
            result[i] = best / (double) windowLen;
        }
        return result;
    }

    /** 当前保存的启动至今峰值窗口计数（60 秒窗口总查询数），供持久化快照读取。 */
    public long lifetimePeakCountRaw() {
        return lifetimePeakCount.get();
    }

    /**
     * 重启回填：把持久化的峰值窗口计数 seed 回 {@link #lifetimePeakCount}。
     * <p>
     * 用 CAS 取 max 而不是直接 set——即便装配期之后误调用也不会让峰值下降，
     * 与"启动至今峰值单调不减"的口径一致。
     *
     * @param peakCount 历史峰值窗口计数（60 秒窗口总查询数），负数忽略
     */
    public void seedLifetimePeakCount(long peakCount) {
        if (peakCount <= 0) {
            return;
        }
        long previous;
        do {
            previous = lifetimePeakCount.get();
            if (peakCount <= previous) {
                return;
            }
        } while (!lifetimePeakCount.compareAndSet(previous, peakCount));
    }

    /** 清空 12 小时秒级缓冲与启动至今峰值（管理端"清除统计数据"）。 */
    public void clear() {
        long staleSecond = Long.MIN_VALUE;
        for (int i = 0; i < SLOT_COUNT; i++) {
            slots.set(i, new SecondCounter(staleSecond));
        }
        lifetimePeakCount.set(0L);
    }

    /** 最近 60 秒窗口的总查询数，作为失败率的分母。 */
    public long queriesInFailureWindow() {
        return queriesInFailureWindow(currentSecond());
    }

    /** 使用指定快照时间基准读取失败率分母。 */
    public long queriesInFailureWindow(long nowSecond) {
        return totalInLastSeconds(MINUTE_SECONDS, nowSecond);
    }

    /**
     * 读取最近 {@code seconds} 秒的每秒查询量，按时间升序返回。
     *
     * <p>每秒一个 long，默认 12 小时即 43200 个点。遍历只发生在历史接口读取时。</p>
     */
    public long[] perSecondHistory(long nowSecond, int seconds) {
        int window = Math.min(seconds, HISTORY_SECONDS);
        long from = nowSecond - window + 1;
        long[] values = new long[window];
        for (int i = 0; i < window; i++) {
            values[i] = slotCount(from + i);
        }
        return values;
    }

    /** 与 {@link #perSecondHistory(long, int)} 对应的起始时间（秒）。 */
    public long historyStartSecond(long nowSecond, int seconds) {
        int window = Math.min(seconds, HISTORY_SECONDS);
        return nowSecond - window + 1;
    }

    private long slotCount(long second) {
        int index = Math.floorMod(second, SLOT_COUNT);
        SecondCounter slot = slots.get(index);
        return slot.second == second ? slot.count.sum() : 0L;
    }

    private long currentSecond() {
        return nanoClock.getAsLong() / 1_000_000_000L;
    }

    private static final class SecondCounter {
        final long second;
        final LongAdder count = new LongAdder();

        SecondCounter(long second) {
            this.second = second;
        }
    }
}