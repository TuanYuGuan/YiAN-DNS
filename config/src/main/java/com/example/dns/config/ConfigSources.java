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