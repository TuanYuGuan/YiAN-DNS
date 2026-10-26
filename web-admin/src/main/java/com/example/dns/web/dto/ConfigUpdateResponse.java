package com.example.dns.web.dto;

import java.util.List;
import java.util.Map;

/**
 * PUT /api/config 响应：applied 为 false 时 errors 携带 ConfigError 明细且配置保持不变（原子性）。
 */
public record ConfigUpdateResponse(boolean applied, List<ValidationError> errors, Map<String, Object> config) {

    public ConfigUpdateResponse {
        errors = errors == null ? List.of() : List.copyOf(errors);
        config = config == null ? Map.of() : Map.copyOf(config);
    }

    public static ConfigUpdateResponse ok(Map<String, Object> config) {
        return new ConfigUpdateResponse(true, List.of(), config);
    }

    public static ConfigUpdateResponse failed(List<ValidationError> errors) {
        return new ConfigUpdateResponse(false, errors, Map.of());
    }
}