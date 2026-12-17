/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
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
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P0-7 DNS 访问日志留存 180 天（等保二级 D3）：
 * 合规关闭默认 7d；合规开启未显式配置默认 180d；显式 <180d 拒绝；
 * 关闭合规后未显式配置回归 7d；P0-4 审计留存逻辑保持独立。
 */
class QueryLogRetentionLevel2Test {

    @TempDir
    Path tempDir;

    private Path writeYaml(String name, String content) throws Exception {
        Path file = tempDir.resolve(name);
        Files.writeString(file, content);
        return file;
    }

    private static String complianceOn(String body) {
        return "compliance:\n"
                + "  level2Enabled: true\n"
                + "web:\n"
                + "  tls:\n"
                + "    terminatedByProxy: true\n"
                + body;
    }

    private static String complianceOff(String body) {
        return "compliance:\n"
                + "  level2Enabled: false\n"
                + "web:\n"
                + "  tls:\n"
                + "    terminatedByProxy: true\n"
                + body;
    }

    @Test
    @DisplayName("合规关闭：未显式配置访问日志留存仍为 7d（历史默认不变）")
    void disabledDefaultStays7d() throws Exception {
        DnsConfig config = DnsConfigManager
                .fromFiles(writeYaml("off-default.yaml", complianceOff("")))
                .load();
        assertEquals("7d", config.storage().queryLogRetention());
        @SuppressWarnings("unchecked")
        Map<String, Object> storage = (Map<String, Object>) config.toTree().get("storage");
        assertEquals("7d", storage.get("queryLogRetention"));
    }

    @Test
    @DisplayName("合规开启：未显式配置访问日志留存默认 180d 且回显到配置树")
    void enabledDefaultBecomes180d() throws Exception {
        DnsConfig config = DnsConfigManager
                .fromFiles(writeYaml("on-default.yaml", complianceOn("")))
                .load();
        assertEquals("180d", config.storage().queryLogRetention());
        @SuppressWarnings("unchecked")
        Map<String, Object> storage = (Map<String, Object>) config.toTree().get("storage");
        assertEquals("180d", storage.get("queryLogRetention"));
        // P0-4 审计留存仍按自己的规则取 180d，未被 P0-7 改动
        assertEquals("180d", config.storage().auditLogRetention());
    }

    @Test
    @DisplayName("合规开启：显式 7d 拒绝加载，错误指向 storage.queryLogRetention 且不回显配置值")
    void enabledRejectsExplicit7d() throws Exception {
        Path yaml = writeYaml("on-7d.yaml",
                complianceOn("storage:\n  queryLogRetention: 7d\n"));
        ConfigValidationException ex = assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(yaml).load());
        ConfigError error = ex.errors().stream()
                .filter(e -> "storage.queryLogRetention".equals(e.path()))
                .findFirst()
                .orElseThrow();
        assertTrue(error.message().contains("180"), "错误信息必须说明最小值为 180 天");
        assertTrue(error.message().contains("DNS 访问日志"), "错误信息必须说明 DNS 访问日志要求");
        assertFalse(error.message().contains("7d"), "错误信息不得回显当前配置值");
    }

    @Test
    @DisplayName("合规开启：180d、360d、自定义 ≥180d 均允许")
    void enabledAllowsAtLeast180d() throws Exception {
        assertEquals("180d", DnsConfigManager.fromFiles(writeYaml("on-180d.yaml",
                complianceOn("storage:\n  queryLogRetention: 180d\n"))).load()
                .storage().queryLogRetention());
        assertEquals("360d", DnsConfigManager.fromFiles(writeYaml("on-360d.yaml",
                complianceOn("storage:\n  queryLogRetention: 360d\n"))).load()
                .storage().queryLogRetention());
        assertEquals("4320h", DnsConfigManager.fromFiles(writeYaml("on-4320h.yaml",
                complianceOn("storage:\n  queryLogRetention: 4320h\n"))).load()
                .storage().queryLogRetention());
    }

    @Test
    @DisplayName("合规开启：179d 与 4319h（低于 180 天）均被拒绝")
    void enabledRejectsBelow180d() throws Exception {
        Path yaml179 = writeYaml("on-179d.yaml",
                complianceOn("storage:\n  queryLogRetention: 179d\n"));
        assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(yaml179).load());
        Path yaml4319 = writeYaml("on-4319h.yaml",
                complianceOn("storage:\n  queryLogRetention: 4319h\n"));
        assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(yaml4319).load());
    }

    @Test
    @DisplayName("合规关闭：显式低值 1h 仍允许，历史校验行为不变")
    void disabledKeepsLegacyValidation() throws Exception {
        DnsConfig config = DnsConfigManager.fromFiles(writeYaml("off-1h.yaml",
                complianceOff("storage:\n  queryLogRetention: 1h\n"))).load();
        assertEquals("1h", config.storage().queryLogRetention());
    }

    @Test
    @DisplayName("开关关闭后未显式配置回归 7d（180d 默认不固化到配置文件）")
    void switchOffRestores7dWhenNotExplicit() throws Exception {
        Path yaml = writeYaml("toggle.yaml", complianceOn(""));
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        assertEquals("180d", manager.load().storage().queryLogRetention());

        Files.writeString(yaml, complianceOff(""));
        assertEquals("7d", DnsConfigManager.fromFiles(yaml).load()
                .storage().queryLogRetention());
    }

    @Test
    @DisplayName("updateOverlay 合规开启且未提交 storage：访问日志默认 180d 且不固化该键")
    void overlayDefaultsTo180dWithoutPersistingDefault() throws Exception {
        Path yaml = writeYaml("overlay.yaml", complianceOff(""));
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        manager.load();

        manager.updateOverlay(Map.of("compliance", Map.of("level2Enabled", true)));

        assertEquals("180d", manager.current().storage().queryLogRetention());
        String persisted = Files.readString(yaml);
        assertFalse(persisted.contains("queryLogRetention"),
                "未显式配置时不得把默认 180d 固化进配置文件");
    }

    @Test
    @DisplayName("updateOverlay 合规开启且显式提交 7d：拒绝保存且现有配置不变")
    void overlayRejectsExplicit7d() throws Exception {
        Path yaml = writeYaml("overlay-reject.yaml", complianceOn(""));
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        manager.load();

        ConfigValidationException ex = assertThrows(ConfigValidationException.class,
                () -> manager.updateOverlay(
                        Map.of("storage", Map.of("queryLogRetention", "7d"))));
        assertTrue(ex.errors().stream()
                .anyMatch(e -> "storage.queryLogRetention".equals(e.path())));
        assertEquals("180d", manager.current().storage().queryLogRetention());
    }
}