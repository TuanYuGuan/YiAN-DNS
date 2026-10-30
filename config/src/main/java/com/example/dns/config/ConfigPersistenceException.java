package com.example.dns.config;

/**
 * 配置已通过校验但写入磁盘失败：运行期配置未应用，保证内存与文件一致。
 */
public final class ConfigPersistenceException extends RuntimeException {

    public ConfigPersistenceException(String message, Throwable cause) {
        super(message, cause);
    }
}