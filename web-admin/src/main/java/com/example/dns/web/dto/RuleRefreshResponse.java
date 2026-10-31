package com.example.dns.web.dto;

/** 远程规则刷新响应：refreshed 为触发的源数量。 */
public record RuleRefreshResponse(boolean accepted, int refreshed, String message) {
}