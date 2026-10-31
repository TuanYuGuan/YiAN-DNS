package com.example.dns.web.dto;

/** 单个上游列表项：名称可空（后端按 URL 自动推导）。 */
public record RuleSourceItem(String name, String url) {
}