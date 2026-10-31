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