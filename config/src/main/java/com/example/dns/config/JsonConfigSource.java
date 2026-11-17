/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.config;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * JSON 配置来源：Jackson databind 仅反序列化为 Map（不启用多态类型）。
 */
public final class JsonConfigSource implements ConfigSource {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final String name;
    private final Path file;

    public JsonConfigSource(Path file) {
        this(file.getFileName().toString(), file);
    }

    public JsonConfigSource(String name, Path file) {
        this.name = name;
        this.file = file;
    }

    @Override
    public String name() {
        return name;
    }

    @Override
    public ConfigNode load() throws IOException {
        if (!Files.exists(file)) {
            return ConfigNode.empty();
        }
        try {
            Map<String, Object> tree = MAPPER.readValue(Files.newInputStream(file),
                    new TypeReference<Map<String, Object>>() {
                    });
            return ConfigNode.of(tree);
        } catch (IOException ex) {
            throw new ConfigFormatException("JSON 解析失败: " + file + " - " + ex.getMessage(), ex);
        }
    }
}