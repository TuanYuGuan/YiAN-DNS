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

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReferenceArray;

/**
 * 实时指标的 5 秒粒度序列：当前 QPS 与 P50/P95/P99/P999，共 60 个槽覆盖最近 5 分钟。
 *
 * <p>采样只发生在管理接口快照时（默认 5 秒一次）：若当前 5 秒桶尚未写入则记录一次，
 * 已写入则不覆盖——保证"每 5 秒至多一个点"。浏览器断连、服务重启造成的空桶
 * 在快照时补 {@code null}，前端据此显示 null（折线断点 + 悬停显示 null），
 * 不会用 0 冒充真实采样。</p>
 *
 * <p>槽按墙钟 5 秒对齐（{@code epochSecond / 5}），与小时桶共用 wall time 轴，
 * 前端可直接用 {@code epochSecond} 反算展示时间。</p>
 */
public final class FiveSecondSamples {

    public static final int INTERVAL_SECONDS = 5;
    /** 5 分钟窗口：60 个槽。 */
    public static final int SLOT_COUNT = 300 / INTERVAL_SECONDS;

    /**
     * 单个采样点；qps 与各分位数为 {@code null} 表示该 5 秒桶没有采样。
     * 分位数无样本（后端 -1）同样落为 {@code null}，与"未采样"区分于有值的 0。
     */
    public record Sample(
            long epochSecond,
            Double qps,
            Double p50Ms,
            Double p95Ms,
            Double p99Ms,
            Double p999Ms
    ) {
    }

    /** 按时间升序的 60 个点；空桶字段为 null。 */
    public record Series(int intervalSeconds, List<Sample> points) {
        public Series {
            points = points == null ? List.of() : List.copyOf(points);
        }
    }

    private final AtomicReferenceArray<Sample> slots = new AtomicReferenceArray<>(SLOT_COUNT);

    /**
     * 快照时采样当前值；当前 5 秒桶已有采样则直接返回（不覆盖首采样）。
     *
     * @param epochMillis wall clock 毫秒，用于 5 秒桶对齐
     * @param qps         当前 QPS（最近 60 秒窗口平均）
     * @param overall     整体延迟分位数快照；无样本时分位数为 -1，落为 null
     */
    public void sample(long epochMillis, double qps, LatencyPercentiles overall) {
        long bucket = epochMillis / 1_000L / INTERVAL_SECONDS;
        long epochSecond = bucket * INTERVAL_SECONDS;
        int index = Math.floorMod(bucket, SLOT_COUNT);
        for (int attempt = 0; attempt < 2; attempt++) {
            Sample existing = slots.get(index);
            if (existing != null && existing.epochSecond() == epochSecond) {
                return;
            }
            if (existing == null || existing.epochSecond() < epochSecond) {
                Sample fresh = new Sample(epochSecond, qps,
                        pct(overall == null ? -1.0 : overall.p50Ms()),
                        pct(overall == null ? -1.0 : overall.p95Ms()),
                        pct(overall == null ? -1.0 : overall.p99Ms()),
                        pct(overall == null ? -1.0 : overall.p999Ms()));
                if (slots.compareAndSet(index, existing, fresh)) {
                    return;
                }
            }
        }
        // 极端 CAS 竞争下丢弃本次采样，下一刷新周期补上。
    }

    /** 清空 5 秒实时序列（管理端"清除统计数据"）。 */
    public void clear() {
        for (int i = 0; i < SLOT_COUNT; i++) {
            slots.set(i, null);
        }
    }

    /**
     * 最近 60 个 5 秒桶的完整序列（含 null 空桶），按时间升序。
     */
    public Series snapshot(long epochMillis) {
        long currentBucket = epochMillis / 1_000L / INTERVAL_SECONDS;
        List<Sample> points = new ArrayList<>(SLOT_COUNT);
        for (long bucket = currentBucket - SLOT_COUNT + 1; bucket <= currentBucket; bucket++) {
            long epochSecond = bucket * INTERVAL_SECONDS;
            Sample slot = slots.get(Math.floorMod(bucket, SLOT_COUNT));
            points.add(slot != null && slot.epochSecond() == epochSecond
                    ? slot
                    : new Sample(epochSecond, null, null, null, null, null));
        }
        return new Series(INTERVAL_SECONDS, points);
    }

    /** 后端无样本的 -1 映射为 null（前端显示 null，而不是误导性的 0ms）。 */
    private static Double pct(double value) {
        return value < 0 ? null : value;
    }
}