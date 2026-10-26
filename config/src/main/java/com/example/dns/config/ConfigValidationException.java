package com.example.dns.config;

import java.util.List;

public class ConfigValidationException extends Exception {

    private final List<ConfigError> errors;

    public ConfigValidationException(List<ConfigError> errors) {
        super(buildMessage(errors));
        this.errors = List.copyOf(errors);
    }

    public List<ConfigError> errors() {
        return errors;
    }

    private static String buildMessage(List<ConfigError> errors) {
        StringBuilder sb = new StringBuilder("配置校验失败（").append(errors.size()).append(" 项）：");
        for (int i = 0; i < errors.size(); i++) {
            if (i > 0) {
                sb.append("; ");
            }
            sb.append(errors.get(i));
        }
        return sb.toString();
    }
}