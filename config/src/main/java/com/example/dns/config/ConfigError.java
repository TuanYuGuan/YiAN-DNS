package com.example.dns.config;

/**
 * 单条配置错误：path 为点分路径（如 server.udpPort），message 为可读描述。
 */
public record ConfigError(String path, String message) {

    @Override
    public String toString() {
        return path + ": " + message;
    }
}