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
 * 上游转发（阶段 4）：多协议传输（UDP/TCP/DoT/DoH）、多上游选择策略
 * （轮询/优先级/故障切换）、熔断健康跟踪、超时重试与并发闸门。
 * 入口：{@link UpstreamForwarder}（注入 DnsHandlerPipeline 的 resolver 位），
 * {@link ConfigUpstreamProvider} 实现 plugin-api 的 DnsUpstreamProvider。
 * 阶段 7 接入 Netty 后可替换传输层实现，选择/熔断/统计逻辑保持不变。
 */
package com.example.dns.upstream;