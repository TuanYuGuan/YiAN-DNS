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
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * server.recursionEnabled（v1.1.0 新增）的配置建模测试：
 * 默认开启、YAML 映射、旧构造器兼容与配置树回显。
 *
 * <p>契约：全局递归开关只影响「未命中本地 Zone」的外部解析路径
 * （开启 RA=1 / 关闭 REFUSED+RA=0），命中本地 Zone 的权威应答 RA 恒为 0，
 * 该行为由 DnsHandlerPipelineRecursionTest 在流水线与 wire 层断言。</p>
 */
class RecursionConfigTest {

    @TempDir
    Path tempDir;

    // 测试场景：默认配置必须开启全局递归，保持升级前（v1.1.0-Beta3 及之前）的递归服务行为
    @Test
    void defaultsEnableRecursion() {
        DnsConfig.ServerConfig server = DnsConfig.ServerConfig.defaults();
        assertTrue(server.recursionEnabled(), "默认必须开启递归，保持升级前行为");
    }

    // 测试场景：旧 10 参与旧 11 参构造器（既有调用点/测试 helper）recursionEnabled 缺省为 true
    @Test
    void legacyConstructorsDefaultRecursionEnabled() {
        DnsConfig.ServerConfig tenArg = new DnsConfig.ServerConfig(
                "0.0.0.0", 53, 53, 0, "",
                DnsConfig.TlsConfig.defaults(), DnsConfig.DotConfig.defaults(),
                DnsConfig.DohConfig.defaults(), DnsConfig.DoqConfig.defaults(), true);
        assertTrue(tenArg.recursionEnabled(), "旧 10 参构造器必须默认开启递归");

        DnsConfig.ServerConfig elevenArg = new DnsConfig.ServerConfig(
                "0.0.0.0", 53, 53, 0, "",
                DnsConfig.TlsConfig.defaults(), DnsConfig.DotConfig.defaults(),
                DnsConfig.DohConfig.defaults(), DnsConfig.DoqConfig.defaults(), true, false);
        assertTrue(elevenArg.recursionEnabled(), "旧 11 参构造器必须默认开启递归");
        assertFalse(elevenArg.ipv6Enabled(), "旧 11 参构造器的 ipv6Enabled 语义不受影响");
    }

    // 测试场景：YAML 显式配置 recursionEnabled: false / true 时映射生效
    @Test
    void yamlMapsRecursionEnabled() throws Exception {
        Path disabled = tempDir.resolve("recursion-off.yaml");
        Files.writeString(disabled, "server:\n"
                + "  udpPort: 15353\n"
                + "  tcpPort: 15353\n"
                + "  recursionEnabled: false\n");
        DnsConfig off = DnsConfigManager.fromFiles(disabled).load();
        assertFalse(off.server().recursionEnabled(), "YAML 显式 false 必须映射为关闭递归");

        Path enabled = tempDir.resolve("recursion-on.yaml");
        Files.writeString(enabled, "server:\n"
                + "  udpPort: 15353\n"
                + "  tcpPort: 15353\n"
                + "  recursionEnabled: true\n");
        DnsConfig on = DnsConfigManager.fromFiles(enabled).load();
        assertTrue(on.server().recursionEnabled(), "YAML 显式 true 必须映射为开启递归");
    }

    // 测试场景：YAML 未写 recursionEnabled 字段时回退内置默认 true（升级兼容）
    @Test
    void yamlWithoutFieldFallsBackToEnabled() throws Exception {
        Path yaml = tempDir.resolve("plain.yaml");
        Files.writeString(yaml, "server:\n  udpPort: 15353\n  tcpPort: 15353\n");
        DnsConfig config = DnsConfigManager.fromFiles(yaml).load();
        assertTrue(config.server().recursionEnabled(), "字段缺失必须回退默认 true");
    }

    // 测试场景：toTree() 配置树必须回显 recursionEnabled，供 GET /api/config 与前端设置面板读取
    @Test
    void toTreeExposesRecursionEnabled() {
        Map<?, ?> tree = DnsConfig.defaults().toTree();
        Object serverNode = tree.get("server");
        assertTrue(serverNode instanceof Map<?, ?>, "server 段必须是映射节点");
        Object value = ((Map<?, ?>) serverNode).get("recursionEnabled");
        assertEquals(Boolean.TRUE, value, "配置树必须回显 recursionEnabled 且默认 true");
    }
}