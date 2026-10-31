package com.example.dns.web.dto;

import java.util.List;

/** GET /api/rules/sources 响应。 */
public record RuleSourceListResponse(List<RuleSourceDto> sources) {
    public RuleSourceListResponse {
        sources = sources == null ? List.of() : List.copyOf(sources);
    }
}