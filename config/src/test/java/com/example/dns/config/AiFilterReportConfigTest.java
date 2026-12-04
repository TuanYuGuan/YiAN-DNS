/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 */

package com.example.dns.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * filter.aiReportEnabled 众包上报开关口径单测（2026-12-04 修复轮回归锁）：
 * 默认 false、yaml true 读取、<b>toTree 回写必含该键</b>（此前前端保存 payload
 * 缺字段导致落盘缺失的根因，在后端链路上以断言反向钉死字段不丢）、
 * 管理面 patch 深合并保留既有值、旧签名兼容。
 */
class AiFilterReportConfigTest {

    @TempDir
    Path dir;

    private Path writeYaml(String name, String content) throws Exception {
        Path file = dir.resolve(name);
        Files.writeString(file, content);
        return file;
    }

    @Test
    void defaultsFalseAndAlwaysExportedByTree() throws Exception {
        DnsConfig config = DnsConfigManager
                .fromFiles(writeYaml("base.yaml", "server:\n  udpPort: 53153\n")).load();
        assertFalse(config.filter().aiReportEnabled());
        Object filterNode = config.toTree().get("filter");
        assertTrue(filterNode instanceof Map<?, ?>);
        assertEquals(Boolean.FALSE, ((Map<?, ?>) filterNode).get("aiReportEnabled"),
                "落盘 config.yaml 必须显式含 aiReportEnabled 键（字段静默丢失防线）");
    }

    @Test
    void yamlTrueMapsAndRoundTripsToTree() throws Exception {
        DnsConfig config = DnsConfigManager
                .fromFiles(writeYaml("report.yaml", """
                        filter:
                          aiDgaEnabled: true
                          aiReportEnabled: true
                        """)).load();
        assertTrue(config.filter().aiReportEnabled());
        assertTrue(config.filter().aiDgaEnabled(), "同节点其他键不受新增字段影响");
        assertEquals(Boolean.TRUE,
                ((Map<?, ?>) config.toTree().get("filter")).get("aiReportEnabled"),
                "toTree 回写值必须等于映射值（保存链路双向钉合）");
    }

    /** 模拟旧前端 payload（只带 aiDgaEnabled/aiModelVersion）：深合并不得吞掉已落盘的 true。 */
    @Test
    void overlayDeepMergeKeepsPersistedTrue() throws Exception {
        DnsConfigManager manager = DnsConfigManager
                .fromFiles(writeYaml("merge.yaml", """
                        filter:
                          aiDgaEnabled: true
                          aiReportEnabled: true
                        """));
        manager.load();
        manager.updateOverlay(Map.of("filter",
                Map.of("aiDgaEnabled", true, "aiModelVersion", "auto")));
        assertTrue(manager.current().filter().aiReportEnabled(),
                "patch 未携带 aiReportEnabled 时保留既有 true（防前端部分字段保存清屏）");
        assertEquals(Boolean.TRUE, ((Map<?, ?>) manager.current().toTree().get("filter"))
                .get("aiReportEnabled"));
    }

    @Test
    void overlayExplicitFalseTurnsOff() throws Exception {
        DnsConfigManager manager = DnsConfigManager
                .fromFiles(writeYaml("off.yaml", """
                        filter:
                          aiDgaEnabled: true
                          aiReportEnabled: true
                        """));
        manager.load();
        manager.updateOverlay(Map.of("filter", Map.of("aiReportEnabled", false)));
        assertFalse(manager.current().filter().aiReportEnabled(),
                "用户在界面关闭上报并保存后必须落 false");
        assertEquals(Boolean.FALSE, ((Map<?, ?>) manager.current().toTree().get("filter"))
                .get("aiReportEnabled"));
    }

    @Test
    void legacySignaturesDefaultFalse() {
        assertFalse(new DnsConfig.FilterConfig(List.of(), List.of(), List.of(),
                List.of()).aiReportEnabled());
        assertFalse(new DnsConfig.FilterConfig(List.of(), List.of(), List.of(),
                List.of(), true, 0.8).aiReportEnabled());
        assertFalse(new DnsConfig.FilterConfig(List.of(), List.of(), List.of(),
                List.of(), true, 0.9, "v1.0.2-Lite").aiReportEnabled());
        assertTrue(new DnsConfig.FilterConfig(List.of(), List.of(), List.of(),
                List.of(), true, 0.9, "auto", true).aiReportEnabled());
    }
}