package com.example.dns.web.dto;

/**
 * POST /api/rules 请求体：content 为规则原文（AdGuard/hosts 语法），group 为 blocklist|allowlist。
 */
public record RuleRequest(String content, String group) {

    public String normalizedGroup() {
        return group == null || group.isBlank() ? "blocklist" : group.trim().toLowerCase();
    }
}