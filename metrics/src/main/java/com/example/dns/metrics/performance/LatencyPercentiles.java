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

/**
 * 一次延迟分位数快照，单位毫秒。
 *
 * <p>样本数为 0 时四个分位数均为 -1，前端据此显示 "—"，与真实的 0ms 区分。
 * 分位数由滑动窗口直方图在 O(桶数) 时间内计算，不保存、不排序原始耗时。</p>
 */
public record LatencyPercentiles(
        double p50Ms,
        double p95Ms,
        double p99Ms,
        double p999Ms,
        long samples
) {

    public static final LatencyPercentiles EMPTY = new LatencyPercentiles(-1.0, -1.0, -1.0, -1.0, 0L);

    public boolean hasSamples() {
        return samples > 0;
    }
}