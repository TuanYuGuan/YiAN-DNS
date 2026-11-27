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

import java.util.Objects;

/**
 * CIDR 网段：网络地址前缀 + 前缀长度。
 *
 * <p>目录名中的主机位会被忽略（例如 {@code v4_192.168.1.5_24} 等价于
 * {@code 192.168.1.0/24}），LPM 匹配只使用前缀长度以内的位。</p>
 *
 * @param ip           网络地址字面量
 * @param prefixLength 前缀长度（IPv4 0..32，IPv6 0..128）
 */
public record CidrBlock(IpAddress ip, int prefixLength) {

    public CidrBlock {
        Objects.requireNonNull(ip, "ip");
        int max = ip.bitLength();
        if (prefixLength < 0 || prefixLength > max) {
            throw new IllegalArgumentException(
                    "前缀长度越界: " + prefixLength + " (0.." + max + ")");
        }
    }

    /** 人类可读形式，用于日志与测试断言。 */
    @Override
    public String toString() {
        return ip + "/" + prefixLength;
    }
}