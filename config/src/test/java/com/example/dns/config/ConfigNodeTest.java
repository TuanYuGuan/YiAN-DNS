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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConfigNodeTest {

    private static ConfigNode node(Map<String, Object> map) {
        return ConfigNode.of(map);
    }

    @Test
    void 点分路径取值() {
        Map<String, Object> server = new LinkedHashMap<>();
        server.put("udpPort", 53);
        server.put("bindAddress", "0.0.0.0");
        ConfigNode n = node(Map.of("server", server));
        assertEquals(53, n.getInt("server.udpPort", -1));
        assertEquals("0.0.0.0", n.getString("server.bindAddress", null));
        assertTrue(n.has("server.udpPort"));
        assertFalse(n.has("server.tcpPort"));
        assertNull(n.get("missing.path"));
    }

    @Test
    void 字符串数字宽容转换() {
        ConfigNode n = node(Map.of("server", Map.of("udpPort", "5353")));
        assertEquals(5353, n.getInt("server.udpPort", -1));
        ConfigNode b = node(Map.of("cache", Map.of("enabled", "true")));
        assertTrue(b.getBoolean("cache.enabled", false));
    }

    @Test
    void 列表取值() {
        ConfigNode n = node(Map.of("filter", Map.of("blocklists", List.of("a.txt", "b.txt"))));
        assertEquals(List.of("a.txt", "b.txt"), n.getStringList("filter.blocklists"));
        assertEquals(List.of(), n.getStringList("filter.missing"));
    }

    @Test
    void 子树节点() {
        ConfigNode n = node(Map.of("server", Map.of("udpPort", 53)));
        assertEquals(53, n.node("server").getInt("udpPort", -1));
        assertTrue(n.node("missing").raw().isEmpty());
    }

    @Test
    void 深合并嵌套递归列表替换() {
        ConfigNode base = node(Map.of(
                "server", new LinkedHashMap<>(Map.of("udpPort", 53, "tcpPort", 53)),
                "filter", Map.of("blocklists", List.of("base.txt"))));
        ConfigNode overlay = node(Map.of(
                "server", Map.of("udpPort", 5353),
                "filter", Map.of("blocklists", List.of("user.txt"))));
        ConfigNode merged = ConfigNode.deepMerge(base, overlay);
        assertEquals(5353, merged.getInt("server.udpPort", -1));
        assertEquals(53, merged.getInt("server.tcpPort", -1));
        assertEquals(List.of("user.txt"), merged.getStringList("filter.blocklists"));
    }

    @Test
    void 深合并空操作() {
        ConfigNode base = node(Map.of("a", 1));
        assertEquals(1, ConfigNode.deepMerge(base, ConfigNode.empty()).getInt("a", -1));
        assertEquals(1, ConfigNode.deepMerge(ConfigNode.empty(), base).getInt("a", -1));
    }

    @Test
    void 顶层键集合() {
        ConfigNode n = node(Map.of("server", Map.of(), "cache", Map.of()));
        assertEquals(2, n.topLevelKeys().size());
        assertTrue(n.topLevelKeys().contains("server"));
    }
}