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

package com.example.dns.storage;

/**
 * AI 疑似 DGA 威胁日志记录（{@code ai_dga_logs} 一行）。
 *
 * <p>仅承载 4 个标量，严禁持有 DnsRequest/DnsResponse/DNS 报文等大对象——
 * 异步队列最多持有数千条几十字节记录，堆内存可控。</p>
 *
 * @param timestampEpochMs 判定发生时间（epoch 毫秒）
 * @param clientIp         发起查询的客户端 IP
 * @param domain           被判定的查询域名（已归一化，无尾点）
 * @param probability      模型输出的恶意概率 {@code [0,1]}
 */
public record AiDgaLogRecord(long timestampEpochMs, String clientIp, String domain,
                             double probability) {
}