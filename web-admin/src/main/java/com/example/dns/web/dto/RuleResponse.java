package com.example.dns.web.dto;

/**
 * 规则写入响应：accepted=false 时 message 说明原因；
 * rewriteRuleCount / customRuleCount 为当前本地重写、自定义规则数
 * （远程规则数见 /api/rules/sources）。
 */
public record RuleResponse(
        boolean accepted,
        String group,
        int addedRules,
        int blockRuleCount,
        int allowRuleCount,
        int rewriteRuleCount,
        int customRuleCount,
        String message
) {
    /** 兼容旧 7 参调用。 */
    public RuleResponse(boolean accepted, String group, int addedRules,
                        int blockRuleCount, int allowRuleCount,
                        int rewriteRuleCount, String message) {
        this(accepted, group, addedRules, blockRuleCount, allowRuleCount,
                rewriteRuleCount, 0, message);
    }

    /** 兼容更早的 6 参调用。 */
    public RuleResponse(boolean accepted, String group, int addedRules,
                        int blockRuleCount, int allowRuleCount, String message) {
        this(accepted, group, addedRules, blockRuleCount, allowRuleCount, 0, 0, message);
    }
}