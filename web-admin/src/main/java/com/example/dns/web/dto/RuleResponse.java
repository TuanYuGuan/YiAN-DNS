package com.example.dns.web.dto;

/**
 * POST /api/rules 响应：accepted 为 false 时 message 说明原因（如规则解析失败）。
 */
public record RuleResponse(
        boolean accepted,
        String group,
        int addedRules,
        int blockRuleCount,
        int allowRuleCount,
        String message
) {
}