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

import java.util.Locale;

/**
 * 视图目录名解析：把 {@code v4_192.168.1.0_24}、{@code v6_2001_db8__32} 还原为 CIDR。
 *
 * <p>目录名用 {@code _} 代替 {@code :}（Windows/Linux 文件名兼容）：
 * IPv4 形如 {@code v4_<点分地址>_<前缀>}；IPv6 形如 {@code v6_<下划线地址>_<前缀>}。
 * 由于 {@code ::} 会被编码成 {@code __}，且前缀长度本身也是数字，解析时从右向左
 * 尝试每一个 {@code _} 作为「地址/前缀」分隔点，直到地址可被 {@link IpAddress} 解析、
 * 前缀合法且版本匹配为止。这样 {@code fe80__1_64}、{@code 2001_db8__32} 都能正确还原。</p>
 */
public final class ViewDirectoryName {

    /** 默认（基线）视图目录名。 */
    public static final String DEFAULT = "default";
    private static final String V4_PREFIX = "v4_";
    private static final String V6_PREFIX = "v6_";

    private ViewDirectoryName() {
    }

    /**
     * 解析网段视图目录名。
     *
     * @param directoryName 目录名（大小写不敏感）
     * @return CIDR；{@code default}、非 {@code v4_/v6_} 前缀或非法编码返回 null
     */
    public static CidrBlock parse(String directoryName) {
        if (directoryName == null) {
            return null;
        }
        String name = directoryName.trim().toLowerCase(Locale.ROOT);
        int version;
        String rest;
        if (name.startsWith(V4_PREFIX)) {
            version = 4;
            rest = name.substring(V4_PREFIX.length());
        } else if (name.startsWith(V6_PREFIX)) {
            version = 6;
            rest = name.substring(V6_PREFIX.length());
        } else {
            return null;
        }
        if (rest.isEmpty()) {
            return null;
        }
        // 从右向左尝试每个下划线作为地址/前缀分隔点
        int split = rest.lastIndexOf('_');
        while (split > 0) {
            String prefixPart = rest.substring(split + 1);
            String addressPart = rest.substring(0, split);
            int prefix = parsePrefix(prefixPart);
            if (prefix >= 0) {
                CidrBlock cidr = build(addressPart, prefix, version);
                if (cidr != null) {
                    return cidr;
                }
                // 末尾单下划线可能属于被截断的 "::"，补一个冒号再试
                if (addressPart.endsWith("_")) {
                    cidr = build(addressPart + "_", prefix, version);
                    if (cidr != null) {
                        return cidr;
                    }
                }
            }
            split = rest.lastIndexOf('_', split - 1);
        }
        return null;
    }

    private static CidrBlock build(String addressPart, int prefix, int version) {
        String address = addressPart.replace('_', ':');
        IpAddress ip = IpAddress.parseLiteral(address);
        if (ip == null || ip.version() != version) {
            return null;
        }
        try {
            return new CidrBlock(ip, prefix);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static int parsePrefix(String value) {
        if (value.isEmpty() || value.length() > 3) {
            return -1;
        }
        int result = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
            result = result * 10 + (c - '0');
        }
        return result;
    }
}