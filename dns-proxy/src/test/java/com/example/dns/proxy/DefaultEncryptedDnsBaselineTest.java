/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of the Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.proxy;

import com.example.dns.config.DnsConfig;
import com.example.dns.config.DnsConfigManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-10 / P1-6：默认启用 DoT/DoH 加密 DNS 基线（示例配置静态基线 + 运行时零改动锁定）。
 *
 * <p>本基线是<b>工程模板层</b>语义，全局约束的落点在运行时：
 * <ol>
 *   <li>示例配置 {@code config.example.yaml}：dot/doh 默认 true、端口 853/443、
 *       TLS 占位路径、<b>绝不携带真实证书/私钥材料</b>；</li>
 *   <li>运行时配置模型默认值 {@code DotConfig/DohConfig/DoqConfig.defaults()}
 *       <b>保持关闭</b>（既有用户配置未写字段 → 升级后行为逐字节不变，向后兼容）；</li>
 *   <li>证书是启动硬前置：显式启用 + 证书缺失 → 启动失败 fail-closed
 *       （既有 TlsMaterialLoader 语义，绝不静默降级明文），level2 两态行为一致
 *       （DoT/DoH 启用历来由用户配置驱动，与合规开关无关——不设运行时门控）；</li>
 *   <li>合规关闭（level2Enabled=false）+ 未写 dot/doh → 启动成功且
 *       dotServer/dohServer 均为 null（历史行为逐字节，全局约束关闭态实测断言）。</li>
 * </ol>
 * DoT/DoH 实现与启动链本身零改动——本测试是行为锁定（防未来误改默认值/静默降级）。
 */
class DefaultEncryptedDnsBaselineTest {

    @TempDir
    Path tempDir;

    private DnsGatewayApplication app;

    @AfterEach
    void tearDown() {
        if (app != null) {
            app.close();
            app = null;
        }
    }

    /** 示例配置路径（surefire workdir=模块 basedir，双路径回退同 ConfigSourcesTest 口径）。 */
    private static Path exampleConfig() {
        Path direct = Path.of("config.example.yaml");
        return Files.exists(direct) ? direct : Path.of("..", "config", "config.example.yaml");
    }

    private static int pickFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    /** 最小可启动网关配置；level2 与 dot 段按需注入。 */
    private Path writeConfig(Integer udpPort, Integer tcpPort, boolean level2,
                             String extraServerBlock) throws IOException {
        Path dataDir = tempDir.resolve("data-" + System.nanoTime());
        Files.createDirectories(dataDir);
        Path configFile = tempDir.resolve("config-" + System.nanoTime() + ".yaml");
        String compliance = level2 ? "compliance:\n  level2Enabled: true\n" : "";
        String webBlock = level2
                ? "web:\n  enabled: false\n  tls:\n    terminatedByProxy: true\n"
                : "web:\n  enabled: false\n";
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: %d
                %s
                upstreams:
                  - address: 127.0.0.1:1
                    protocol: UDP
                cache:
                  enabled: false
                storage:
                  dataDir: %s
                logging:
                  queryLogEnabled: true
                %s%s""".formatted(udpPort, tcpPort,
                extraServerBlock == null ? "" : extraServerBlock,
                dataDir, webBlock, compliance),
                StandardCharsets.UTF_8);
        return configFile;
    }

    private DnsGatewayApplication buildApp(Path configFile) {
        return DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .exitOnShutdown(false)
                .build();
    }

    // ===================== 1. 示例配置静态基线 =====================

    @Test
    @DisplayName("示例配置基线：DoT/DoH 默认开启、端口 Wiki 口径、DoQ 不开、证书占位")
    void exampleConfigCarriesEncryptedBaseline() throws Exception {
        Path example = exampleConfig();
        assertTrue(Files.exists(example), "示例配置必须存在: " + example.toAbsolutePath());
        DnsConfigManager manager = DnsConfigManager.fromFiles(example);
        DnsConfig config = manager.load();

        assertTrue(config.server().dot().enabled(), "示例配置 DoT 必须默认开启（P1-10 基线）");
        assertEquals(853, config.server().dot().port(), "DoT 端口按 Wiki 口径 853");
        assertTrue(config.server().doh().enabled(), "示例配置 DoH 必须默认开启（P1-10 基线）");
        assertEquals(443, config.server().doh().port(), "DoH 端口按 Wiki 口径 443");
        assertEquals("/dns-query", config.server().doh().path(), "DoH 路径默认 /dns-query");
        assertFalse(config.server().doq().enabled(), "DoQ 不入默认基线（按需启用）");
        assertFalse(config.server().tls().certFile().isBlank(), "证书占位路径必须存在");
        assertFalse(config.server().tls().keyFile().isBlank(), "私钥占位路径必须存在");
    }

    @Test
    @DisplayName("示例配置安全：绝不携带真实证书/私钥材料（仅占位路径）")
    void exampleConfigCarriesNoRealKeyMaterial() throws Exception {
        String text = Files.readString(exampleConfig(), StandardCharsets.UTF_8);
        assertFalse(text.contains("BEGIN PRIVATE KEY"), "示例配置不得含私钥材料");
        assertFalse(text.contains("BEGIN RSA PRIVATE KEY"), "示例配置不得含私钥材料");
        assertFalse(text.contains("BEGIN CERTIFICATE"), "示例配置不得含证书材料");
        assertFalse(text.contains("BEGIN EC PRIVATE KEY"), "示例配置不得含私钥材料");
        assertTrue(text.contains("TLS/fullchain.pem") && text.contains("TLS/privkey.pem"),
                "必须保持占位路径口径（Wiki 5.3 替换为真实证书）");
    }

    // ===================== 2. 运行时默认值锁定（向后兼容） =====================

    @Test
    @DisplayName("运行时默认值保持关闭：defaults() 与缺字段配置均不启用（既有部署零变化）")
    void runtimeDefaultsStayDisabledForBackwardCompatibility() throws Exception {
        DnsConfig defaults = DnsConfig.defaults();
        assertFalse(defaults.server().dot().enabled(),
                "全局约束：运行时默认配置不默认开启 DoT");
        assertFalse(defaults.server().doh().enabled(),
                "全局约束：运行时默认配置不默认开启 DoH");
        assertFalse(defaults.server().doq().enabled(), "DoQ 默认关闭");
        assertEquals(853, defaults.server().dot().port());
        assertEquals(443, defaults.server().doh().port());

        // 旧用户配置文件（未写 dot/doh 字段）→ 加载后保持关闭（逐字节向后兼容）
        Path legacy = tempDir.resolve("legacy.yaml");
        Files.writeString(legacy, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: 5353
                upstreams:
                  - address: 127.0.0.1:1
                    protocol: UDP
                web:
                  enabled: false
                """, StandardCharsets.UTF_8);
        DnsConfig loaded = DnsConfigManager.fromFiles(legacy).load();
        assertFalse(loaded.server().dot().enabled(), "旧配置升级后不得隐式开启 DoT");
        assertFalse(loaded.server().doh().enabled(), "旧配置升级后不得隐式开启 DoH");
    }

    // ===================== 3. 证书缺失 fail-closed（level2 两态一致） =====================

    @Test
    @DisplayName("证书缺失 fail-closed：显式启用 DoT 无证书 → 启动失败绝不降级明文")
    void missingCertificateFailsStartupClosed() throws Exception {
        Path configFile = writeConfig(pickFreePort(), pickFreePort(), false, """
                  dot:
                    enabled: true
                    port: %d
                  tls:
                    certFile: %s
                    keyFile: %s
                """.formatted(pickFreePort(),
                tempDir.resolve("no-such-cert.pem"), tempDir.resolve("no-such-key.pem")));
        app = buildApp(configFile);

        Exception failure = assertThrows(Exception.class, () -> app.start(),
                "证书缺失必须启动失败（fail-closed），绝不静默降级为明文");
        String chain = messagesOf(failure);
        assertTrue(chain.contains("证书"), "失败原因必须指明证书问题: " + chain);
        assertFalse(app.isStarted(), "启动失败后不得处于已启动态");
        assertNull(app.dotServer(), "DoT 服务器不得残留");
    }

    @Test
    @DisplayName("fail-closed 与合规开关无关：level2=true 同样证书前置（启用由配置驱动）")
    void missingCertificateFailsClosedRegardlessOfLevel2() throws Exception {
        Path configFile = writeConfig(pickFreePort(), pickFreePort(), true, """
                  dot:
                    enabled: true
                    port: %d
                  tls:
                    certFile: %s
                    keyFile: %s
                """.formatted(pickFreePort(),
                tempDir.resolve("missing.pem"), tempDir.resolve("missing-key.pem")));
        app = buildApp(configFile);
        Exception failure = assertThrows(Exception.class, () -> app.start());
        assertTrue(messagesOf(failure).contains("证书"),
                "level2=true 同为 fail-closed: " + messagesOf(failure));
    }

    // ===================== 4. 合规关闭回归（全局约束实测断言） =====================

    @Test
    @DisplayName("合规关闭 + 未写 dot/doh：启动成功且无任何加密监听（历史行为逐字节）")
    void level2OffWithoutSecureConfigKeepsHistoricalStartup() throws Exception {
        Path configFile = writeConfig(pickFreePort(), pickFreePort(), false, null);
        app = buildApp(configFile);
        app.start();   // 不得抛异常（无证书要求、无端口占用）

        assertTrue(app.isStarted(), "网关本体照常启动");
        assertNull(app.dotServer(), "未显式启用 → DoT 监听不得存在（历史行为）");
        assertNull(app.dohServer(), "未显式启用 → DoH 监听不得存在（历史行为）");
    }

    @Test
    @DisplayName("合规开启 + 未写 dot/doh：同样不隐式启用（默认值不随开关变化）")
    void level2OnWithoutSecureConfigDoesNotImplicitlyEnable() throws Exception {
        Path configFile = writeConfig(pickFreePort(), pickFreePort(), true, null);
        app = buildApp(configFile);
        app.start();

        assertTrue(app.isStarted());
        assertNull(app.dotServer(),
                "全局约束：开关不隐式开启 DoT（启用永远是用户显式配置行为）");
        assertNull(app.dohServer(), "开关不隐式开启 DoH");
    }

    /** 异常链全部消息拼接（启动链可能包装 GatewayStartupException）。 */
    private static String messagesOf(Throwable t) {
        StringBuilder sb = new StringBuilder();
        for (Throwable cursor = t; cursor != null; cursor = cursor.getCause()) {
            sb.append(String.valueOf(cursor.getMessage())).append(" | ");
            if (cursor.getCause() == cursor) {
                break;
            }
        }
        assertNotNull(sb.toString());
        return sb.toString();
    }
}