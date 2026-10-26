package com.example.dns.config;

import java.nio.file.Path;
import java.util.Locale;

/**
 * 配置来源工厂：按扩展名（.yaml/.yml/.json）自动选择解析器。
 */
public final class ConfigSources {

    private ConfigSources() {
    }

    public static ConfigSource fromPath(Path file) {
        String fileName = file.getFileName().toString().toLowerCase(Locale.ROOT);
        if (fileName.endsWith(".json")) {
            return new JsonConfigSource(file);
        }
        if (fileName.endsWith(".yaml") || fileName.endsWith(".yml")) {
            return new YamlConfigSource(file);
        }
        throw new IllegalArgumentException("不支持的配置文件扩展名（需 .yaml/.yml/.json）: " + file);
    }
}