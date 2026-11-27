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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * server.ipv6Enabled（v1.1.0 新增）的配置建模测试：
 * 默认关闭、YAML 映射、旧构造器兼容与监听地址换算矩阵。
 */
class ServerConfigIpv6Test {

    @TempDir
    Path tempDir;

    // 测试场景：默认配置未开启 IPv6，bindAddress 与 listenBindAddress 均为 0.0.0.0，行为与升级前一致
    @Test
    void defaultsKeepIpv6Disabled() {
        DnsConfig.ServerConfig server = DnsConfig.ServerConfig.defaults();
        assertFalse(server.ipv6Enabled(), "默认必须关闭 IPv6，保持升级前 IPv4 行为");
        assertEquals("0.0.0.0", server.bindAddress());
        assertEquals("0.0.0.0", server.listenBindAddress());
        assertFalse(server.isIpv6ListenEffective());
    }

    // 测试场景：旧 10 参构造器（既有调用点）ipv6Enabled 缺省为 false
    @Test
    void legacyConstructorDefaultsIpv6Disabled() {
        DnsConfig.ServerConfig server = new DnsConfig.ServerConfig(
                "0.0.0.0", 53, 53, 0, "",
                DnsConfig.TlsConfig.defaults(), DnsConfig.DotConfig.defaults(),
                DnsConfig.DohConfig.defaults(), DnsConfig.DoqConfig.defaults(), true);
        assertFalse(server.ipv6Enabled(), "旧 10 参构造器必须默认关闭 IPv6");
        assertFalse(server.udpEnabled() == false, "旧构造器 udpEnabled 参数不受影响");
    }

    // 测试场景：YAML 配置 ipv6Enabled: true 时映射生效，通配 0.0.0.0 换算为 :: 双栈监听
    @Test
    void yamlMapsIpv6EnabledAndResolvesWildcard() throws Exception {
        Path yaml = tempDir.resolve("ipv6-on.yaml");
        Files.writeString(yaml, "server:\n"
                + "  bindAddress: 0.0.0.0\n"
                + "  ipv6Enabled: true\n"
                + "  udpPort: 15353\n"
                + "  tcpPort: 15353\n");
        DnsConfig config = DnsConfigManager.fromFiles(yaml).load();
        assertTrue(config.server().ipv6Enabled(), "YAML 显式配置必须映射 ipv6Enabled");
        assertEquals("::", config.server().listenBindAddress(),
                "ipv6Enabled=true 且通配 IPv4 时实际监听地址必须换算为 ::");
        assertTrue(config.server().isIpv6ListenEffective());
    }

    // 测试场景：YAML 未写 ipv6Enabled 字段时回退内置默认 false（升级兼容）
    @Test
    void yamlWithoutIpv6FieldKeepsDisabled() throws Exception {
        Path yaml = tempDir.resolve("plain.yaml");
        Files.writeString(yaml, "server:\n  udpPort: 15353\n  tcpPort: 15353\n");
        DnsConfig config = DnsConfigManager.fromFiles(yaml).load();
        assertFalse(config.server().ipv6Enabled(), "字段缺失必须回退默认 false");
        assertEquals("0.0.0.0", config.server().listenBindAddress());
    }

    // 测试场景：监听地址换算矩阵——显式 IPv6 原样、显式非通配 IPv4 忽略开关、关闭时恒等
    @Test
    void listenAddressResolutionMatrix() {
        assertEquals("0.0.0.0", server("0.0.0.0", false).listenBindAddress());
        assertEquals("::", server("0.0.0.0", true).listenBindAddress());
        assertEquals("::1", server("::1", true).listenBindAddress());
        assertEquals("::1", server("::1", false).listenBindAddress(),
                "bindAddress 本身已是 IPv6 时不受开关影响（旧版已支持的写法）");
        assertEquals("192.168.1.10", server("192.168.1.10", true).listenBindAddress(),
                "显式指定非通配 IPv4 时必须保持原绑定，保护既有 IPv4 用户");
        assertEquals("dns.local", server("dns.local", true).listenBindAddress(),
                "主机名不做换算，由启动 WARN 提示开关未生效");

        assertTrue(server("0.0.0.0", true).isIpv6ListenEffective());
        assertTrue(server("::1", true).isIpv6ListenEffective());
        assertFalse(server("192.168.1.10", true).isIpv6ListenEffective(),
                "开关被显式 IPv4 忽略时必须可被启动 WARN 识别");
        assertFalse(server("::", false).isIpv6ListenEffective(),
                "开关关闭时即使地址是 IPv6，开关也不算生效");
    }

    private static DnsConfig.ServerConfig server(String bindAddress, boolean ipv6Enabled) {
        return new DnsConfig.ServerConfig(bindAddress, 53, 53, 0, "",
                DnsConfig.TlsConfig.defaults(), DnsConfig.DotConfig.defaults(),
                DnsConfig.DohConfig.defaults(), DnsConfig.DoqConfig.defaults(), true, ipv6Enabled);
    }
}
