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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P0-6 递归 ACL 配置：server.allowRecursion 默认空、YAML 映射、IPv4/IPv6 CIDR
 * 合法性校验与非法配置启动失败。
 */
class RecursionAclConfigTest {

    @TempDir
    Path tempDir;

    @Test
    @DisplayName("默认 allowRecursion 为空；旧构造器保持兼容")
    void defaultsEmptyAndLegacyConstructorsCompatible() {
        assertTrue(DnsConfig.ServerConfig.defaults().allowRecursion().isEmpty());
        DnsConfig.ServerConfig old = new DnsConfig.ServerConfig(
                "0.0.0.0", 53, 53, 0, "",
                DnsConfig.TlsConfig.defaults(), DnsConfig.DotConfig.defaults(),
                DnsConfig.DohConfig.defaults(), DnsConfig.DoqConfig.defaults(), true);
        assertTrue(old.allowRecursion().isEmpty());
    }

    @Test
    @DisplayName("YAML allowRecursion 列表映射并回显到配置树")
    void yamlMapsAllowRecursion() throws Exception {
        Path file = tempDir.resolve("acl.yaml");
        Files.writeString(file, """
                server:
                  udpPort: 15353
                  tcpPort: 15353
                  allowRecursion:
                    - 192.168.0.0/16
                    - 10.0.0.0/8
                    - 127.0.0.0/8
                    - 2001:db8::/32
                """);
        DnsConfig config = DnsConfigManager.fromFiles(file).load();
        assertEquals(List.of("192.168.0.0/16", "10.0.0.0/8", "127.0.0.0/8",
                "2001:db8::/32"), config.server().allowRecursion());
        @SuppressWarnings("unchecked")
        Map<String, Object> serverNode = (Map<String, Object>) config.toTree().get("server");
        assertEquals(List.of("192.168.0.0/16", "10.0.0.0/8", "127.0.0.0/8",
                "2001:db8::/32"), serverNode.get("allowRecursion"));
    }

    @Test
    @DisplayName("合法 IPv4/IPv6 CIDR 与单地址允许")
    void validCidrsAccepted() throws Exception {
        Path file = tempDir.resolve("acl-valid.yaml");
        Files.writeString(file, """
                server:
                  allowRecursion:
                    - 192.168.1.0/24
                    - 192.168.1.10/32
                    - 10.0.0.0/8
                    - 127.0.0.0/8
                    - ::1/128
                    - 2001:db8::/32
                """);
        assertEquals(6, DnsConfigManager.fromFiles(file).load()
                .server().allowRecursion().size());
    }

    @Test
    @DisplayName("非法 CIDR/通配符/主机名启动失败并指向 server.allowRecursion[i]")
    void invalidCidrsRejected() throws Exception {
        Path file = tempDir.resolve("acl-invalid.yaml");
        Files.writeString(file, """
                server:
                  allowRecursion:
                    - 999.1.1.1
                    - 192.168.0.0/33
                    - example.com
                    - "*"
                """);
        ConfigValidationException ex = assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(file).load());
        assertTrue(ex.errors().stream()
                .anyMatch(e -> e.path().startsWith("server.allowRecursion[")));
    }
}