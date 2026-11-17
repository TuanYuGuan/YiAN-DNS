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

import com.example.dns.api.DnsRequest;

/**
 * DNS 过滤引擎门面。
 * 旧接口 evaluate(String) 保留兼容；新代码使用 evaluate(DnsRequest) 获得
 * NXDOMAIN / 自定义 IP 重写等完整动作语义与按用户档案解析能力。
 */
public interface FilterEngine {

    FilterDecision evaluate(String normalizedQname);

    default FilterResult evaluate(DnsRequest request) {
        FilterDecision decision = evaluate(request.normalizedQname());
        return decision == FilterDecision.BLOCK
                ? FilterResult.blockedNx()
                : FilterResult.allowed();
    }

    void reload();
}