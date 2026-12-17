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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P0-5 审计 syslog 可选转发配置：默认关闭、host/port 映射、非法端口拒绝。
 */
class AuditSyslogConfigTest {

    @TempDir
    Path tempDir;

    @Test
    @DisplayName("默认不启用 syslog；YAML 可配置 host/port")
    void mapsOptionalSyslogTarget() throws Exception {
        assertEquals("", DnsConfig.defaults().logging().auditSyslogHost());
        assertEquals(514, DnsConfig.defaults().logging().auditSyslogPort());

        Path file = tempDir.resolve("syslog.yaml");
        Files.writeString(file, """
                logging:
                  auditSyslogHost: 127.0.0.1
                  auditSyslogPort: 5514
                """);
        DnsConfig config = DnsConfigManager.fromFiles(file).load();
        assertEquals("127.0.0.1", config.logging().auditSyslogHost());
        assertEquals(5514, config.logging().auditSyslogPort());
        assertTrue(String.valueOf(config.toTree()).contains("auditSyslogHost"));
    }

    @Test
    @DisplayName("配置了 syslog host 时非法端口拒绝加载")
    void rejectsInvalidSyslogPort() throws Exception {
        Path file = tempDir.resolve("syslog-bad-port.yaml");
        Files.writeString(file, """
                logging:
                  auditSyslogHost: 127.0.0.1
                  auditSyslogPort: 70000
                """);
        ConfigValidationException ex = assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(file).load());
        assertTrue(ex.errors().stream()
                .anyMatch(e -> "logging.auditSyslogPort".equals(e.path())));
    }
}