/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

/**
 * 一条慢日志（Slow Log）。
 *
 * <p><b>严禁大对象：</b>本记录只保留域名、查询类型、耗时、时间、客户端 IP 五个核心字段，
 * 不持有 {@code DnsRequest}/{@code DnsResponse}/报文 {@code ByteBuf} 等任何引用，
 * 防止慢查询堆积时把 JVM 堆内存撑爆。</p>
 *
 * @param timestampEpochMs 查询开始时间（epoch 毫秒）
 * @param clientIp         客户端 IP（IPv4/IPv6 文本）
 * @param domain           查询域名（已归一化的 qname）
 * @param queryType        查询类型（A/AAAA/CNAME/TXT/MX/...）
 * @param elapsedMs        查询耗时（毫秒）
 */
public record SlowLogRecord(long timestampEpochMs,
                            String clientIp,
                            String domain,
                            String queryType,
                            long elapsedMs) {

    /** 域名长度上限（字符）。 */
    public static final int MAX_DOMAIN_LENGTH = 255;
    /** 客户端 IP 长度上限（字符）。 */
    public static final int MAX_CLIENT_IP_LENGTH = 64;

    public SlowLogRecord {
        clientIp = normalize(clientIp, MAX_CLIENT_IP_LENGTH, "unknown");
        domain = normalize(domain, MAX_DOMAIN_LENGTH, "");
        queryType = normalize(queryType, 32, "");
        if (elapsedMs < 0) {
            elapsedMs = 0L;
        }
    }

    private static String normalize(String value, int max, String fallback) {
        if (value == null) {
            return fallback;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return fallback;
        }
        return trimmed.length() <= max ? trimmed : trimmed.substring(0, max);
    }
}