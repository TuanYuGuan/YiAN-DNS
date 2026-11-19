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
 * 最近 60 秒解析失败分类快照。
 *
 * <p>{@code total = upstreamTimeoutOrServfail + refused}，
 * {@code nxdomain} 属于正常业务响应，<b>不计入 total、不参与失败率</b>。
 * {@code rate = total / 同窗口总查询数}，上限固定为 100%（1.0）。</p>
 */
public record FailuresSnapshot(
        long total,
        long upstreamTimeoutOrServfail,
        long refused,
        long nxdomain,
        double rate,
        int windowSeconds
) {

    public static FailuresSnapshot empty(int windowSeconds) {
        return new FailuresSnapshot(0L, 0L, 0L, 0L, 0.0, windowSeconds);
    }
}