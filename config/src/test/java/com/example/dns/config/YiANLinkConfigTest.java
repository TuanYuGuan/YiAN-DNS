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
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class YiANLinkConfigTest {

    @TempDir
    Path tempDir;

    private static final String VALID_PSK = Base64.getEncoder()
            .encodeToString("0123456789abcdef0123456789abcdef".getBytes());

    @Test
    void yamlSectionIsMapped() throws Exception {
        Path yaml = tempDir.resolve("yianlink.yaml");
        Files.writeString(yaml, """
                yianlink:
                  enabled: true
                  port: 16833
                  psk: %s
                """.formatted(VALID_PSK));
        DnsConfig config = DnsConfigManager.fromFiles(yaml).load();
        assertTrue(config.yianlink().enabled());
        assertEquals(16833, config.yianlink().port());
        assertEquals(VALID_PSK, config.yianlink().psk());
    }

    @Test
    void defaultIsDisabledOn6833() {
        DnsConfig config = DnsConfig.defaults();
        assertFalse(config.yianlink().enabled());
        assertEquals(6833, config.yianlink().port());
        assertEquals("", config.yianlink().psk());
    }

    @Test
    void enabledRequiresValid256BitPsk() throws Exception {
        Path shortPsk = tempDir.resolve("short.yaml");
        Files.writeString(shortPsk, """
                yianlink:
                  enabled: true
                  psk: %s
                """.formatted(Base64.getEncoder().encodeToString(new byte[16])));
        assertThrows(ConfigValidationException.class, () -> DnsConfigManager.fromFiles(shortPsk).load());

        Path missing = tempDir.resolve("missing.yaml");
        Files.writeString(missing, """
                yianlink:
                  enabled: true
                """);
        assertThrows(ConfigValidationException.class, () -> DnsConfigManager.fromFiles(missing).load());
    }

    @Test
    void portMustNotConflictWithTcpListeners() throws Exception {
        Path yaml = tempDir.resolve("conflict.yaml");
        Files.writeString(yaml, """
                server:
                  tcpPort: 6833
                yianlink:
                  enabled: true
                  port: 6833
                  psk: %s
                """.formatted(VALID_PSK));
        ConfigValidationException error = assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(yaml).load());
        assertTrue(error.getMessage().contains("yianlink.port") || error.getMessage().contains("端口相同"));
    }
}