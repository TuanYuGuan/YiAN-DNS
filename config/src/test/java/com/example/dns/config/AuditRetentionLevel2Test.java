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
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P0-4 审计日志留存 180 天（等保二级 C2）：
 * <ol>
 *   <li>合规关闭：默认 90d、校验行为与历史完全一致；</li>
 *   <li>合规开启：未显式配置默认 180d；显式 <180d 拒绝加载/保存；</li>
 *   <li>合规开启：180d / 360d / 自定义 ≥180d 均允许；</li>
 *   <li>开关关闭后未显式配置回归 90d（默认值不固化）；</li>
 *   <li>错误信息只说明字段与最小值，不回显配置值。</li>
 * </ol>
 */
class AuditRetentionLevel2Test {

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
    @DisplayName("合规关闭：未显式配置审计留存仍为 90d（历史默认不变）")
    void disabledDefaultStays90d() throws Exception {
        DnsConfig config = DnsConfigManager
                .fromFiles(writeYaml("off-default.yaml", complianceOff("")))
                .load();
        assertEquals("90d", config.storage().auditLogRetention());
        @SuppressWarnings("unchecked")
        Map<String, Object> storage = (Map<String, Object>) config.toTree().get("storage");
        assertEquals("90d", storage.get("auditLogRetention"));
    }

    @Test
    @DisplayName("合规开启：未显式配置时审计留存默认 180d 且回显到配置树")
    void enabledDefaultBecomes180d() throws Exception {
        DnsConfig config = DnsConfigManager
                .fromFiles(writeYaml("on-default.yaml", complianceOn("")))
                .load();
        assertEquals("180d", config.storage().auditLogRetention());
        @SuppressWarnings("unchecked")
        Map<String, Object> storage = (Map<String, Object>) config.toTree().get("storage");
        assertEquals("180d", storage.get("auditLogRetention"));
    }

    @Test
    @DisplayName("合规开启：显式 90d 拒绝加载，错误指向字段且不回显配置值")
    void enabledRejectsExplicit90d() throws Exception {
        Path yaml = writeYaml("on-90d.yaml", complianceOn("storage:\n  auditLogRetention: 90d\n"));
        ConfigValidationException ex = assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(yaml).load());
        ConfigError error = ex.errors().stream()
                .filter(e -> "storage.auditLogRetention".equals(e.path()))
                .findFirst()
                .orElseThrow();
        assertTrue(error.message().contains("180"), "错误信息必须说明最小值为 180 天");
        assertTrue(error.message().contains("等保二级"), "错误信息必须说明等保二级要求");
        assertFalse(error.message().contains("90d"), "错误信息不得回显当前配置值");
    }

    @Test
    @DisplayName("合规开启：180d、360d、自定义 ≥180d 均允许")
    void enabledAllowsAtLeast180d() throws Exception {
        assertEquals("180d", DnsConfigManager.fromFiles(writeYaml("on-180d.yaml",
                complianceOn("storage:\n  auditLogRetention: 180d\n"))).load()
                .storage().auditLogRetention());
        assertEquals("360d", DnsConfigManager.fromFiles(writeYaml("on-360d.yaml",
                complianceOn("storage:\n  auditLogRetention: 360d\n"))).load()
                .storage().auditLogRetention());
        assertEquals("4320h", DnsConfigManager.fromFiles(writeYaml("on-4320h.yaml",
                complianceOn("storage:\n  auditLogRetention: 4320h\n"))).load()
                .storage().auditLogRetention());
    }

    @Test
    @DisplayName("合规开启：179d 与 4319h（低于 180 天）均被拒绝")
    void enabledRejectsBelow180d() throws Exception {
        Path yaml179 = writeYaml("on-179d.yaml", complianceOn("storage:\n  auditLogRetention: 179d\n"));
        assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(yaml179).load());
        Path yaml4319 = writeYaml("on-4319h.yaml", complianceOn("storage:\n  auditLogRetention: 4319h\n"));
        assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(yaml4319).load());
    }

    @Test
    @DisplayName("合规关闭：显式低值（1h）仍允许，历史校验行为不变")
    void disabledKeepsLegacyValidation() throws Exception {
        DnsConfig config = DnsConfigManager.fromFiles(writeYaml("off-1h.yaml",
                complianceOff("storage:\n  auditLogRetention: 1h\n"))).load();
        assertEquals("1h", config.storage().auditLogRetention());
    }

    @Test
    @DisplayName("开关关闭后未显式配置回归 90d（180d 默认不固化到配置文件）")
    void switchOffRestores90dWhenNotExplicit() throws Exception {
        Path yaml = writeYaml("toggle.yaml", complianceOn(""));
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        assertEquals("180d", manager.load().storage().auditLogRetention());

        Files.writeString(yaml, complianceOff(""));
        assertEquals("90d", DnsConfigManager.fromFiles(yaml).load()
                .storage().auditLogRetention());
    }

    @Test
    @DisplayName("updateOverlay 合规开启且未提交 storage：默认 180d 且写回文件不固化该键")
    void overlayDefaultsTo180dWithoutPersistingDefault() throws Exception {
        Path yaml = writeYaml("overlay.yaml", complianceOff(""));
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        manager.load();

        manager.updateOverlay(Map.of("compliance", Map.of("level2Enabled", true)));

        assertEquals("180d", manager.current().storage().auditLogRetention());
        String persisted = Files.readString(yaml);
        assertFalse(persisted.contains("auditLogRetention"),
                "未显式配置时不得把默认 180d 固化进配置文件");
    }

    @Test
    @DisplayName("updateOverlay 合规开启且显式提交 90d：拒绝保存且现有配置不变")
    void overlayRejectsExplicit90d() throws Exception {
        Path yaml = writeYaml("overlay-reject.yaml", complianceOn(""));
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        manager.load();

        ConfigValidationException ex = assertThrows(ConfigValidationException.class,
                () -> manager.updateOverlay(
                        Map.of("storage", Map.of("auditLogRetention", "90d"))));
        assertTrue(ex.errors().stream()
                .anyMatch(e -> "storage.auditLogRetention".equals(e.path())));
        assertEquals("180d", manager.current().storage().auditLogRetention());
    }
}