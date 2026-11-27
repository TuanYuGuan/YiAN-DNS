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

import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * 已解析的 IP 字面量（IPv4 4 字节 / IPv6 16 字节）。
 *
 * <p>解析只接受<b>字面量</b>：IPv4 由本类逐段解析；IPv6 先做字符集校验，
 * 再交给 {@link InetAddress#getByName(String)}。因为输入已限定为字面量字符集，
 * 不会触发任何 DNS 查询或阻塞式名称解析。IPv4-mapped IPv6（{@code ::ffff:a.b.c.d}）
 * 归一化为 IPv4，便于同时命中 {@code v4_} 网段目录。</p>
 *
 * @param version 4 或 6
 * @param bytes   网络序字节数组；调用方不得修改
 */
public record IpAddress(int version, byte[] bytes) {

    /** IPv4 字节长度。 */
    public static final int IPV4_BYTES = 4;
    /** IPv6 字节长度。 */
    public static final int IPV6_BYTES = 16;

    public IpAddress {
        if (version != 4 && version != 6) {
            throw new IllegalArgumentException("不支持的 IP 版本: " + version);
        }
        if (bytes == null || bytes.length != (version == 4 ? IPV4_BYTES : IPV6_BYTES)) {
            throw new IllegalArgumentException("IP 字节长度与版本不匹配");
        }
    }

    /**
     * 解析 IP 字面量；非法输入返回 null（不抛异常，不触发 DNS 解析）。
     *
     * <p>会剥离 IPv6 链路本地地址可能携带的 {@code %scope} 后缀，
     * 因为客户端地址来自 {@code InetAddress.getHostAddress()}，可能包含 scope id。</p>
     *
     * @param raw 待解析字符串，可为 null
     * @return 解析结果；非法时为 null
     */
    public static IpAddress parseLiteral(String raw) {
        if (raw == null) {
            return null;
        }
        String value = raw.trim();
        if (value.isEmpty()) {
            return null;
        }
        int scope = value.indexOf('%');
        if (scope >= 0) {
            value = value.substring(0, scope);
            if (value.isEmpty()) {
                return null;
            }
        }
        return value.indexOf(':') < 0 ? parseIpv4(value) : parseIpv6(value);
    }

    private static IpAddress parseIpv4(String value) {
        byte[] result = new byte[IPV4_BYTES];
        int part = 0;
        int current = 0;
        boolean hasDigit = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '.') {
                if (!hasDigit || part >= IPV4_BYTES - 1) {
                    return null;
                }
                result[part++] = (byte) current;
                current = 0;
                hasDigit = false;
                continue;
            }
            if (c < '0' || c > '9') {
                return null;
            }
            current = current * 10 + (c - '0');
            if (current > 255) {
                return null;
            }
            hasDigit = true;
        }
        if (!hasDigit || part != IPV4_BYTES - 1) {
            return null;
        }
        result[part] = (byte) current;
        return new IpAddress(4, result);
    }

    private static IpAddress parseIpv6(String value) {
        // 先做字面量字符集校验：只允许十六进制、冒号和内嵌 IPv4 的点，
        // 确保 getByName 不会把输入当作主机名去查询 DNS。
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
            if (!ok) {
                return null;
            }
        }
        try {
            InetAddress address = InetAddress.getByName(value);
            byte[] bytes = address.getAddress();
            if (bytes.length == IPV4_BYTES) {
                // IPv4-mapped IPv6 归一化为 IPv4，便于命中 v4_ 网段目录
                return new IpAddress(4, bytes);
            }
            return bytes.length == IPV6_BYTES ? new IpAddress(6, bytes) : null;
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /** 按位读取：0 表示最低位（LSB 在右侧），与 CIDR 前缀语义一致。 */
    boolean bit(int index) {
        return ((bytes[index >>> 3] >> (7 - (index & 7))) & 1) == 1;
    }

    /** 位长度（IPv4=32，IPv6=128）。 */
    int bitLength() {
        return version == 4 ? 32 : 128;
    }

    /** 人类可读形式（仅日志/测试使用，不参与热路径）。 */
    @Override
    public String toString() {
        try {
            return InetAddress.getByAddress(bytes).getHostAddress();
        } catch (UnknownHostException e) {
            return "invalid";
        }
    }
}