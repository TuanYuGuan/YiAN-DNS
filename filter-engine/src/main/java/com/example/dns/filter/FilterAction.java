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

package com.example.dns.filter;

import java.util.Objects;

/**
 * 规则命中后的响应动作：
 * BLOCK_NXDOMAIN 返回不存在；REWRITE_A / REWRITE_AAAA 返回自定义 IP；
 * CUSTOM_CNAME 返回自定义 CNAME；PASS 仅用于白名单放行。
 */
public record FilterAction(FilterActionType type, String value, int ttl) {

    public FilterAction {
        Objects.requireNonNull(type, "type");
        if (ttl < 0) {
            ttl = 0;
        }
    }

    public static FilterAction pass() {
        return new FilterAction(FilterActionType.PASS, null, 0);
    }

    public static FilterAction nxdomain() {
        return new FilterAction(FilterActionType.BLOCK_NXDOMAIN, null, 0);
    }

    public static FilterAction rewriteA(String ipv4, int ttl) {
        return new FilterAction(FilterActionType.REWRITE_A, ipv4, ttl);
    }

    public static FilterAction rewriteAaaa(String ipv6, int ttl) {
        return new FilterAction(FilterActionType.REWRITE_AAAA, ipv6, ttl);
    }

    public static FilterAction customCname(String target, int ttl) {
        return new FilterAction(FilterActionType.CUSTOM_CNAME, target, ttl);
    }
}