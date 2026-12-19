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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-11 / P1-7：管理面最小化暴露基线（行为锁定测试，防未来误改）。
 *
 * <p>现状校正：三层默认（defaults()/缺省回落/示例配置）自首次提交即为 127.0.0.1，
 * 本测试是<b>锁定</b>而非变更验证；运行时产品代码本轮零改动。</p>
 * <ol>
 *   <li>默认基线：defaults() 与缺省/空白字段回落均 127.0.0.1；</li>
 *   <li>显式配置优先：0.0.0.0/公网 IP 原样保留，绝不静默覆盖
 *       （2026-12-06 拍板：合规关闭时公网绑定是许可形态，勿加阻断/告警）；</li>
 *   <li>e2e：默认配置启动 → 实际绑定回环（level2=false 关闭态断言=历史行为）；</li>
 *   <li>e2e：合规关 + 显式 0.0.0.0 → wildcard 生效（拍板行为锁定）；</li>
 *   <li>e2e：合规开 + 显式 0.0.0.0 → 强制改绑回环 + WARN（既有 H1 层锁定）；</li>
 *   <li>端口占用 → PortInUseException（绑定失败语义与地址值无关，既有退出码链）。</li>
 * </ol>
 */
class WebBindAddressMinimizationTest {

    @TempDir
    Path tempDir;

    private DnsGatewayApplication app;
    private PrintStream originalErr;
    private ByteArrayOutputStream errBuffer;

    @AfterEach
    void tearDown() {
        if (originalErr != null) {
            System.setErr(originalErr);
            originalErr = null;
        }
        if (app != null) {
            app.close();
            app = null;
        }
    }

    private static int pickFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    /** 最小网关配置；webBind=null 表示整行不写（缺省回落场景）。 */
    private Path writeConfig(int udpPort, int tcpPort, int webPort, boolean level2,
                             String webBind) throws IOException {
        Path dataDir = tempDir.resolve("data-" + System.nanoTime());
        Files.createDirectories(dataDir);
        Path configFile = tempDir.resolve("config-" + System.nanoTime() + ".yaml");
        String bindLine = webBind == null ? "" : "  bindAddress: " + webBind + "\n";
        String compliance = level2 ? "compliance:\n  level2Enabled: true\n" : "";
        String webTls = level2 ? "  tls:\n    terminatedByProxy: true\n" : "";
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: %d
                upstreams:
                  - address: 127.0.0.1:1
                    protocol: UDP
                cache:
                  enabled: false
                storage:
                  dataDir: %s
                logging:
                  queryLogEnabled: true
                web:
                  enabled: true
                %s  port: %d
                %s%s""".formatted(udpPort, tcpPort, dataDir, bindLine, webPort,
                webTls, compliance),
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

    private void captureErr() {
        originalErr = System.err;
        errBuffer = new ByteArrayOutputStream(4096);
        System.setErr(new PrintStream(errBuffer, true, StandardCharsets.UTF_8));
    }

    private String stopCaptureErr() {
        String out = errBuffer == null ? "" : errBuffer.toString(StandardCharsets.UTF_8);
        if (originalErr != null) {
            System.setErr(originalErr);
            originalErr = null;
        }
        return out;
    }

    // ===================== 1. 默认基线锁定 =====================

    @Test
    @DisplayName("默认基线：defaults() 与缺省/空白字段回落均 127.0.0.1")
    void defaultsAndAbsentFieldResolveToLoopback() throws Exception {
        assertEquals("127.0.0.1", DnsConfig.defaults().web().bindAddress(),
                "defaults() 必须锁定回环（P1-7 基线，防未来误改）");

        Path absent = writeConfig(pickFreePort(), pickFreePort(), pickFreePort(), false, null);
        assertEquals("127.0.0.1",
                com.example.dns.config.DnsConfigManager.fromFiles(absent).load()
                        .web().bindAddress(),
                "未写 web.bindAddress 必须回落 127.0.0.1");

        Path blank = writeConfig(pickFreePort(), pickFreePort(), pickFreePort(), false, "\"\"");
        assertEquals("127.0.0.1",
                com.example.dns.config.DnsConfigManager.fromFiles(blank).load()
                        .web().bindAddress(),
                "空白 web.bindAddress 必须回落 127.0.0.1（紧凑构造器兜底）");
    }

    @Test
    @DisplayName("显式配置优先：0.0.0.0/公网 IP 原样保留，配置层绝不覆盖")
    void explicitUserBindIsNeverOverridden() throws Exception {
        Path wildcard = writeConfig(pickFreePort(), pickFreePort(), pickFreePort(), false,
                "0.0.0.0");
        assertEquals("0.0.0.0",
                com.example.dns.config.DnsConfigManager.fromFiles(wildcard).load()
                        .web().bindAddress(),
                "显式 0.0.0.0 必须按用户配置生效（2026-12-06 拍板：允许公网绑定）");

        Path publicIp = writeConfig(pickFreePort(), pickFreePort(), pickFreePort(), false,
                "203.0.113.5");
        assertEquals("203.0.113.5",
                com.example.dns.config.DnsConfigManager.fromFiles(publicIp).load()
                        .web().bindAddress(),
                "显式公网 IP 必须原样保留");
    }

    // ===================== 2. e2e 绑定行为锁定 =====================

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规关 + 默认配置：管理面实际仅绑回环（关闭态=历史行为实测断言）")
    void defaultStartupBindsLoopbackOnly() throws Exception {
        Path configFile = writeConfig(pickFreePort(), pickFreePort(), pickFreePort(),
                false, null);
        app = buildApp(configFile);
        app.start();
        assertTrue(app.isStarted());
        InetSocketAddress bound = app.webAdmin().localAddress();
        assertNotNull(bound.getAddress(), "默认绑定必须有确定地址");
        assertTrue(bound.getAddress().isLoopbackAddress(),
                "默认配置下管理面必须仅绑回环: " + bound);
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规关 + 显式 0.0.0.0：wildcard 绑定生效（拍板行为锁定，无阻断无告警）")
    void explicitWildcardBindHonoredWhenLevel2Off() throws Exception {
        Path configFile = writeConfig(pickFreePort(), pickFreePort(), pickFreePort(),
                false, "0.0.0.0");
        captureErr();
        app = buildApp(configFile);
        app.start();
        String err = stopCaptureErr();
        assertTrue(app.isStarted());
        InetSocketAddress bound = app.webAdmin().localAddress();
        assertTrue(bound.getAddress().isAnyLocalAddress(),
                "显式 0.0.0.0 必须 wildcard 生效（不得强制覆盖）: " + bound);
        assertFalse(err.contains("强制改为 127.0.0.1"),
                "合规关闭不得触发强制改绑 WARN: " + err);
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("合规开 + 显式 0.0.0.0：强制改绑回环 + WARN（既有 H1 层行为锁定）")
    void level2OnForcesLoopbackEvenWhenExplicitWildcard() throws Exception {
        Path configFile = writeConfig(pickFreePort(), pickFreePort(), pickFreePort(),
                true, "0.0.0.0");
        captureErr();
        app = buildApp(configFile);
        app.start();
        String err = stopCaptureErr();
        assertTrue(app.isStarted());
        InetSocketAddress bound = app.webAdmin().localAddress();
        assertTrue(bound.getAddress().isLoopbackAddress(),
                "合规开启时非回环绑定必须强制改回 127.0.0.1: " + bound);
        assertTrue(err.contains("等保二级合规要求管理面仅监听回环")
                        && err.contains("强制改为 127.0.0.1"),
                "强制改绑必须打 WARN 告知: " + err);
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("端口占用：PortInUseException 既有语义（绑定失败与地址值无关）")
    void webPortOccupiedFailsWithPortInUse() throws Exception {
        int webPort = pickFreePort();
        Path configFile = writeConfig(pickFreePort(), pickFreePort(), webPort, false, null);
        try (ServerSocket squatter = new ServerSocket(webPort)) {
            app = buildApp(configFile);
            DnsGatewayApplication.PortInUseException failure =
                    assertThrows(DnsGatewayApplication.PortInUseException.class,
                            () -> app.start(),
                            "回环默认地址下端口占用必须走既有 PortInUseException 语义");
            assertTrue(String.valueOf(failure.getMessage()).contains("Web"),
                    "异常必须指明 Web 协议面: " + failure.getMessage());
        }
        assertFalse(app.isStarted(), "启动失败不得处于已启动态（逆序回滚）");
    }
}