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

package com.example.dns.core.codec;

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;

/**
 * DNS 报文编解码门面。阶段 2 接入 dnsjava 实现；
 * 当前为骨架，仅定义契约。
 */
public interface DnsCodec {

    DnsRequest decodeQuery(byte[] packet, String clientAddress, long receivedAtEpochMs);

    byte[] encodeResponse(DnsResponse response, byte[] originalQuery);
}