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

import java.util.List;

/**
 * 网段视图的最长前缀匹配（LPM）索引：IPv4/IPv6 各一棵二进制前缀树（Radix Tree）。
 *
 * <p>查询复杂度 O(32) 或 O(128)，与网段目录数量无关；<b>不会遍历所有网段</b>。
 * 树在构建完成后只读，经 {@link ZoneSnapshot} 的 volatile 字段安全发布，
 * 查询路径无锁、无同步块。</p>
 */
public final class ViewTree {

    private final BitNode ipv4Root;
    private final BitNode ipv6Root;
    private final int viewCount;

    private ViewTree(BitNode ipv4Root, BitNode ipv6Root, int viewCount) {
        this.ipv4Root = ipv4Root;
        this.ipv6Root = ipv6Root;
        this.viewCount = viewCount;
    }

    /** 空树：任何客户端 IP 都不命中网段视图（回退 default）。 */
    public static ViewTree empty() {
        return new ViewTree(new BitNode(), new BitNode(), 0);
    }

    /**
     * 从网段视图列表构建 LPM 索引；没有 CIDR 的视图（default）被忽略。
     *
     * @param views 视图列表，可为 null
     * @return 不可变索引
     */
    public static ViewTree build(List<ZoneView> views) {
        BitNode ipv4 = new BitNode();
        BitNode ipv6 = new BitNode();
        int count = 0;
        if (views != null) {
            for (ZoneView view : views) {
                CidrBlock cidr = view.cidr();
                if (cidr == null) {
                    continue;
                }
                insert(cidr.ip().version() == 4 ? ipv4 : ipv6, cidr, view);
                count++;
            }
        }
        return new ViewTree(ipv4, ipv6, count);
    }

    /**
     * 按客户端 IP 做最长前缀匹配。
     *
     * @param clientIp IP 字面量（可带 {@code %scope}）；非法/为空时返回 null
     * @return 最长前缀命中的视图；未命中返回 null（调用方回退 default）
     */
    public ZoneView lookup(String clientIp) {
        IpAddress ip = IpAddress.parseLiteral(clientIp);
        if (ip == null) {
            return null;
        }
        BitNode node = ip.version() == 4 ? ipv4Root : ipv6Root;
        ZoneView best = node.view;
        for (int i = 0; i < ip.bitLength(); i++) {
            node = ip.bit(i) ? node.one : node.zero;
            if (node == null) {
                return best;
            }
            if (node.view != null) {
                best = node.view;
            }
        }
        return best;
    }

    /** 已索引的网段视图数量。 */
    public int viewCount() {
        return viewCount;
    }

    private static void insert(BitNode root, CidrBlock cidr, ZoneView view) {
        BitNode node = root;
        IpAddress ip = cidr.ip();
        for (int i = 0; i < cidr.prefixLength(); i++) {
            if (ip.bit(i)) {
                if (node.one == null) {
                    node.one = new BitNode();
                }
                node = node.one;
            } else {
                if (node.zero == null) {
                    node.zero = new BitNode();
                }
                node = node.zero;
            }
        }
        // 同一前缀重复出现时保留先注册者（目录名唯一，正常不会发生）
        if (node.view == null) {
            node.view = view;
        }
    }

    /** 前缀树节点：构建期填充，发布后只读。 */
    private static final class BitNode {
        private BitNode zero;
        private BitNode one;
        private ZoneView view;
    }
}