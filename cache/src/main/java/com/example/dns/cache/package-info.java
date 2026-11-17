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

/**
 * 缓存模块（阶段 5）：Caffeine 引擎 + 负缓存 + 命中统计 + DnsCacheProvider 实现。
 * <ul>
 *   <li>{@link DnsCache}：键值缓存接口（get/put/evict/clear/stats），键为 "qname|qtype"</li>
 *   <li>{@link SimpleTtlCache}：阶段 3 的 ConcurrentHashMap 惰性 TTL 实现（兼容保留）</li>
 *   <li>{@link CaffeineDnsCache}：Caffeine 实现——per-entry TTL、NXDOMAIN 负 TTL、
 *       maximumSize（W-TinyLFU）、recordStats 命中统计，分段并发安全</li>
 *   <li>{@link CachingDnsCacheProvider}：plugin-api {@code DnsCacheProvider} 接口实现，
 *       负责请求级寻址、负缓存策略与不可缓存错误过滤</li>
 * </ul>
 * 与上游协作：DnsHandlerPipeline 未命中 → UpstreamForwarder → minTtl put（NXDOMAIN 走负 TTL），
 * 命中直接回包（fromCache=true，不访问上游）。
 */
package com.example.dns.cache;