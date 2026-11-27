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

package com.example.dns.zone;

import com.example.dns.api.RecordType;

import java.util.Objects;

/**
 * 从 BIND 文件解析出的单条资源记录（不可变）。
 *
 * <p>{@code value} 采用 dnsjava 的 rdata 文本形式：A/AAAA 为 IP 字面量，
 * CNAME/PTR/NS 为去掉尾部点的主机名，TXT/MX/SRV/SOA 为 {@code rdataToString()} 的规范文本。
 * 该文本可被 {@code Record.fromString(..., Name.root)} 无损回读，因此编码层无需手写每种类型。</p>
 *
 * @param owner 记录 owner（小写、无尾点）
 * @param type  记录类型
 * @param ttl   记录 TTL（秒）
 * @param value rdata 文本
 */
public record ZoneRecord(String owner, RecordType type, int ttl, String value) {

    public ZoneRecord {
        Objects.requireNonNull(owner, "owner");
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(value, "value");
        if (owner.isEmpty()) {
            throw new IllegalArgumentException("owner 不能为空");
        }
        if (ttl < 0) {
            ttl = 0;
        }
    }
}