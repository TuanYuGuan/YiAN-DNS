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
 * 解析失败分类。
 *
 * <p>失败口径（详见 docs/performance-metrics.md）：
 * <ul>
 *   <li>{@link #UPSTREAM}：SERVFAIL / UPSTREAM_TIMEOUT / UPSTREAM_FAILURE——
 *       SERVFAIL 或网络层面的超时、连接失败，属于解析失败；</li>
 *   <li>{@link #REFUSED}：REFUSED，属于解析失败；</li>
 *   <li>{@link #NXDOMAIN}：域名不存在，属于正常 DNS 业务响应，<b>仅单列观察，不计入失败数</b>。</li>
 * </ul>
 * FORMERR / NOTIMP / INTERNAL_ERROR / CACHE_ERROR 以及主动过滤应答
 * （BLOCK_NXDOMAIN / FILTERED）均不属于解析失败，调用方不得上报。</p>
 */
public enum FailureKind {
    UPSTREAM,
    REFUSED,
    NXDOMAIN
}