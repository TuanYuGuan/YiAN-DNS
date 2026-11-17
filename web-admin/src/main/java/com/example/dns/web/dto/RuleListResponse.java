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

import java.util.List;

/**
 * GET /api/rules?group=... 响应：某个列表的本地规则原文、计数与上游源状态。
 */
public record RuleListResponse(String group, String content,
                               int blockRuleCount, int allowRuleCount,
                               int rewriteRuleCount, int customRuleCount,
                               List<RuleSourceDto> sources) {
    public RuleListResponse {
        content = content == null ? "" : content;
        sources = sources == null ? List.of() : List.copyOf(sources);
    }
}