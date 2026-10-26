package com.example.dns.web.dto;

import java.util.List;

/**
 * 统一 API 错误响应：code 机器可读，errors 携带字段级明细（如配置校验错误）。
 */
public record ApiError(String code, String message, List<ValidationError> errors) {

    public ApiError {
        errors = errors == null ? List.of() : List.copyOf(errors);
    }

    public static ApiError of(String code, String message) {
        return new ApiError(code, message, List.of());
    }

    public static ApiError validation(String message, List<ValidationError> errors) {
        return new ApiError("VALIDATION_FAILED", message, errors);
    }
}