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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConfigSourcesTest {

    @TempDir
    Path tempDir;

    @Test
    void 加载YAML文件() throws Exception {
        Path file = tempDir.resolve("config.yaml");
        Files.writeString(file, """
                server:
                  udpPort: 5353
                cache:
                  enabled: false
                """);
        ConfigNode node = new YamlConfigSource(file).load();
        assertEquals(5353, node.getInt("server.udpPort", -1));
        assertFalse(node.getBoolean("cache.enabled", true));
    }

    @Test
    void 加载JSON文件() throws Exception {
        Path file = tempDir.resolve("config.json");
        Files.writeString(file, """
                {"server":{"udpPort":5300},"web":{"port":9090}}
                """);
        ConfigNode node = new JsonConfigSource(file).load();
        assertEquals(5300, node.getInt("server.udpPort", -1));
        assertEquals(9090, node.getInt("web.port", -1));
    }

    @Test
    void 缺失文件返回空树() throws Exception {
        Path missing = tempDir.resolve("nope.yaml");
        assertTrue(new YamlConfigSource(missing).load().raw().isEmpty());
        assertTrue(new JsonConfigSource(tempDir.resolve("nope.json")).load().raw().isEmpty());
    }

    @Test
    void 非法YAML抛格式异常() throws Exception {
        Path file = tempDir.resolve("bad.yaml");
        Files.writeString(file, "server: [unclosed");
        assertThrows(ConfigFormatException.class, () -> new YamlConfigSource(file).load());
    }

    @Test
    void 非法JSON抛格式异常() throws Exception {
        Path file = tempDir.resolve("bad.json");
        Files.writeString(file, "{not json}");
        assertThrows(ConfigFormatException.class, () -> new JsonConfigSource(file).load());
    }

    @Test
    void YAML根节点非映射抛异常() throws Exception {
        Path file = tempDir.resolve("list.yaml");
        Files.writeString(file, "- a\n- b\n");
        assertThrows(ConfigFormatException.class, () -> new YamlConfigSource(file).load());
    }

    @Test
    void 扩展名自动探测() throws Exception {
        assertTrue(ConfigSources.fromPath(Path.of("a.yaml")) instanceof YamlConfigSource);
        assertTrue(ConfigSources.fromPath(Path.of("a.yml")) instanceof YamlConfigSource);
        assertTrue(ConfigSources.fromPath(Path.of("a.json")) instanceof JsonConfigSource);
        assertThrows(IllegalArgumentException.class, () -> ConfigSources.fromPath(Path.of("a.properties")));
    }

    @Test
    void 示例配置文件可解析() throws Exception {
        Path example = Path.of("config.example.yaml");
        if (!Files.exists(example)) {
            example = Path.of("..", "config", "config.example.yaml");
        }
        ConfigNode node = new YamlConfigSource(example).load();
        assertEquals(53, node.getInt("server.udpPort", -1));
        assertEquals(3, node.getList("upstreams").size());
        assertEquals(2, node.getStringList("filter.blocklists").size());
        assertEquals("192.168.2.0/24",
                ((java.util.Map<?, ?>) node.getList("filter.clients").get(0)).get("client"));
        assertEquals(8080, node.getInt("web.port", -1));
        assertEquals(20, node.getInt("plugins.example-filter.topN", -1));

        Path jsonExample = Path.of("config.example.json");
        if (!Files.exists(jsonExample)) {
            jsonExample = Path.of("..", "config", "config.example.json");
        }
        ConfigNode jsonNode = new JsonConfigSource(jsonExample).load();
        assertEquals(53, jsonNode.getInt("server.udpPort", -1));
        assertEquals(60, jsonNode.getLong("cache.negativeTtlSeconds", -1));
    }

    @Test
    void ConfigNode根类型错误() {
        assertThrows(IllegalArgumentException.class, () -> ConfigNode.of("string"));
        assertInstanceOf(ConfigNode.class, ConfigNode.of(null));
    }

}