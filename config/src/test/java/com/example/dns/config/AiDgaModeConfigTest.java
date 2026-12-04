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
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * filter.aiDgaMode 运行模式口径单测：OBSERVE 默认、大小写宽松、错值静默降级
 * OBSERVE（Review 红线 3）、toTree 回写必含键、overlay 深合并保留、旧签名兼容。
 */
class AiDgaModeConfigTest {

    @TempDir
    Path dir;

    private Path writeYaml(String name, String content) throws Exception {
        Path file = dir.resolve(name);
        Files.writeString(file, content);
        return file;
    }

    @Test
    void parseIsCaseInsensitiveAndTrims() {
        assertSame(AiDgaMode.BLOCK, AiDgaMode.parse("block", AiDgaMode.OBSERVE));
        assertSame(AiDgaMode.BLOCK, AiDgaMode.parse("  BLOCK  ", AiDgaMode.OBSERVE));
        assertSame(AiDgaMode.OBSERVE, AiDgaMode.parse("ObSeRvE", AiDgaMode.BLOCK));
    }

    /** 红线 3：非法字符必须强制降级 OBSERVE（安全方向 = 少拦截）。 */
    @Test
    void invalidValueDegradesToObserve() {
        for (String garbage : new String[]{"DISABLED", "block-all", "1", "NXDOMAIN", "拦截"}) {
            assertSame(AiDgaMode.OBSERVE, AiDgaMode.parse(garbage, AiDgaMode.BLOCK), garbage);
        }
        assertSame(AiDgaMode.BLOCK, AiDgaMode.parse(null, AiDgaMode.BLOCK),
                "缺失应回退传入的 fallback（当前已生效值），而非强制默认");
    }

    @Test
    void defaultsAndLegacySignaturesAreObserve() {
        assertSame(AiDgaMode.OBSERVE, DnsConfig.FilterConfig.defaults().aiDgaMode());
        assertSame(AiDgaMode.OBSERVE, new DnsConfig.FilterConfig(List.of(), List.of(),
                List.of(), List.of()).aiDgaMode());
        assertSame(AiDgaMode.OBSERVE, new DnsConfig.FilterConfig(List.of(), List.of(),
                List.of(), List.of(), true, 0.9, "auto").aiDgaMode());
        assertSame(AiDgaMode.OBSERVE, new DnsConfig.FilterConfig(List.of(), List.of(),
                List.of(), List.of(), true, 0.9, "auto", true).aiDgaMode());
        assertSame(AiDgaMode.OBSERVE, new DnsConfig.FilterConfig(List.of(), List.of(),
                List.of(), List.of(), true, 0.9, "auto", true, null).aiDgaMode());
    }

    @Test
    void yamlBlockMapsAndRoundTripsToTree() throws Exception {
        DnsConfig config = DnsConfigManager
                .fromFiles(writeYaml("mode.yaml", """
                        filter:
                          aiDgaEnabled: true
                          aiDgaMode: BLOCK
                        """)).load();
        assertSame(AiDgaMode.BLOCK, config.filter().aiDgaMode());
        assertEquals("BLOCK", ((Map<?, ?>) config.toTree().get("filter")).get("aiDgaMode"),
                "toTree 回写必须输出枚举名（落盘 round-trip）");
    }

    @Test
    void yamlGarbageDegradesInMapping() throws Exception {
        DnsConfig config = DnsConfigManager
                .fromFiles(writeYaml("bad-mode.yaml", """
                        filter:
                          aiDgaEnabled: true
                          aiDgaMode: DISABLED
                        """)).load();
        assertSame(AiDgaMode.OBSERVE, config.filter().aiDgaMode());
        assertEquals("OBSERVE", ((Map<?, ?>) config.toTree().get("filter")).get("aiDgaMode"),
                "错值净化后落盘必须写 OBSERVE（界面回显与后端一致性）");
    }

    @Test
    void overlayPatchWithoutModeKeepsCurrent() throws Exception {
        DnsConfigManager manager = DnsConfigManager
                .fromFiles(writeYaml("merge-mode.yaml", """
                        filter:
                          aiDgaEnabled: true
                          aiDgaMode: BLOCK
                        """));
        manager.load();
        manager.updateOverlay(Map.of("filter", Map.of("aiModelVersion", "auto")));
        assertSame(AiDgaMode.BLOCK, manager.current().filter().aiDgaMode(),
                "patch 不含 aiDgaMode 时深合并保留既有模式");
    }
}