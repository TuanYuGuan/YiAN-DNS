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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 等保二级统一开关配置建模：
 * <ol>
 *   <li>默认关闭（行为与历史版本一致）；</li>
 *   <li>YAML {@code compliance.level2Enabled} 映射；</li>
 *   <li>缺失字段回退关闭；</li>
 *   <li>{@code toTree()} 回显供 GET /api/config 与前端设置页读取；</li>
 *   <li>旧 11 参构造器编译兼容（默认关闭）。</li>
 * </ol>
 */
class ComplianceConfigTest {

    @Test
    @DisplayName("默认关闭等保二级")
    void defaultsDisabled() {
        assertFalse(DnsConfig.defaults().compliance().level2Enabled());
        assertFalse(DnsConfig.ComplianceConfig.defaults().level2Enabled());
    }

    @Test
    @DisplayName("YAML compliance.level2Enabled 映射生效")
    void yamlMapsSwitch(@TempDir Path dir) throws Exception {
        Path on = dir.resolve("compliance-on.yaml");
        Files.writeString(on, "server:\n"
                + "  udpPort: 15353\n"
                + "  tcpPort: 15353\n"
                + "compliance:\n"
                + "  level2Enabled: true\n"
                + "web:\n"
                + "  tls:\n"
                + "    terminatedByProxy: true\n");
        DnsConfig config = DnsConfigManager.fromFiles(on).load();
        assertTrue(config.compliance().level2Enabled());
    }

    @Test
    @DisplayName("YAML 缺失 compliance 段回退关闭")
    void yamlWithoutSectionFallsBack(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("no-compliance.yaml");
        Files.writeString(file, "server:\n  udpPort: 15353\n  tcpPort: 15353\n");
        DnsConfig config = DnsConfigManager.fromFiles(file).load();
        assertFalse(config.compliance().level2Enabled());
    }

    @Test
    @DisplayName("toTree 回显 compliance.level2Enabled")
    void toTreeExposesSwitch() {
        DnsConfig config = DnsConfig.defaults();
        Object compliance = config.toTree().get("compliance");
        assertNotNull(compliance, "compliance 段必须回显");
        assertTrue(compliance instanceof Map<?, ?>);
        assertTrue(Boolean.FALSE.equals(((Map<?, ?>) compliance).get("level2Enabled")));
    }

    @Test
    @DisplayName("旧 11 参构造器兼容：合规开关默认关闭")
    void legacyConstructorsDefaultDisabled() {
        DnsConfig config = new DnsConfig(DnsConfig.ServerConfig.defaults(),
                DnsConfig.StorageConfig.defaults(), java.util.List.of(),
                UpstreamPolicy.defaults(), DnsConfig.FilterConfig.defaults(),
                DnsConfig.CacheConfig.defaults(), DnsConfig.LoggingConfig.defaults(),
                DnsConfig.WebConfig.defaults(), YiANLinkConfig.defaults(),
                Map.of(), java.util.List.of());
        assertFalse(config.compliance().level2Enabled());
    }
}