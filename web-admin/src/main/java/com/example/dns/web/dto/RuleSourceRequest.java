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

package com.example.dns.web.dto;

/**
 * 远程规则源写入请求：url 支持 http/https；name 可选；group=blocklist|allowlist|rewrite；
 * intervalSeconds 最小 60 秒，缺省 3600；enabled 缺省 true。
 */
public record RuleSourceRequest(String name, String url, String group,
                                Integer intervalSeconds, Boolean enabled) {

    public int normalizedIntervalSeconds() {
        return intervalSeconds == null ? 3600 : Math.max(60, intervalSeconds);
    }

    public boolean normalizedEnabled() {
        return enabled == null || enabled;
    }
}