package com.example.dns.web.dto;

import com.example.dns.config.ConfigError;

import java.util.ArrayList;
import java.util.List;

/**
 * 字段级校验错误 DTO；提供 ConfigError ↔ ValidationError 互转。
 */
public record ValidationError(String path, String message) {

    public static List<ValidationError> fromConfigErrors(List<ConfigError> errors) {
        List<ValidationError> result = new ArrayList<>(errors.size());
        for (ConfigError error : errors) {
            result.add(new ValidationError(error.path(), error.message()));
        }
        return List.copyOf(result);
    }
}