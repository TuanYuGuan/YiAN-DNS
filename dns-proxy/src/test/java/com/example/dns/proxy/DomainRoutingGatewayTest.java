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

package com.example.dns.proxy;

import com.example.dns.config.ConfigValidationException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 域名分流 Gateway 级集成：配置生效、热更新原子切换、转发器重建后规则保留、
 * 环路配置在保存层被整体拒绝。
 */
class DomainRoutingGatewayTest {

    @TempDir
    Path tempDir;

    @Test
    void 启动即按分流规则直连专属上游() throws Exception {
        try (UpstreamStubDnsServer designated = new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR);
             UpstreamStubDnsServer fallback = new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR)) {
            int udpPort = pickFreePort();
            Path configFile = writeConfig(udpPort,
                    List.of("127.0.0.1:" + fallback.port()),
                    List.of(Map.of("domainPattern", "*.routed.test",
                            "upstreamAddress", "127.0.0.1:" + designated.port(),
                            "timeoutMs", 2000)));
            DnsGatewayApplication app = buildApp(configFile);
            app.start();
            try {
                awaitRules(app, 1);
                assertEquals(Rcode.NOERROR, queryUdp(udpPort, "a.routed.test"));
                assertEquals(1, designated.receivedCount(), "命中分流必须直连专属上游");
                assertEquals(0, fallback.receivedCount(), "命中分流不得进入默认调度池");

                assertEquals(Rcode.NOERROR, queryUdp(udpPort, "other.test"));
                assertEquals(1, fallback.receivedCount(), "未命中走默认调度");
            } finally {
                app.close();
            }
        }
    }

    @Test
    void 域名分流配置热更新立即生效() throws Exception {
        try (UpstreamStubDnsServer designated = new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR);
             UpstreamStubDnsServer fallback = new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR)) {
            int udpPort = pickFreePort();
            Path configFile = writeConfig(udpPort,
                    List.of("127.0.0.1:" + fallback.port()), List.of());
            DnsGatewayApplication app = buildApp(configFile);
            app.start();
            try {
                awaitRules(app, 0);

                app.configManager().updateOverlay(Map.of("domainRouting", List.of(
                        Map.of("domainPattern", "*.routed.test",
                                "upstreamAddress", "127.0.0.1:" + designated.port(),
                                "timeoutMs", 2000))));
                awaitRules(app, 1);
                assertEquals(Rcode.NOERROR, queryUdp(udpPort, "a.routed.test"));
                assertEquals(1, designated.receivedCount(), "保存配置后分流立即生效（无需重启）");

                app.configManager().updateOverlay(Map.of("domainRouting", List.of()));
                awaitRules(app, 0);
                assertEquals(Rcode.NOERROR, queryUdp(udpPort, "a.routed.test"));
                assertEquals(1, fallback.receivedCount(), "规则清空后回到默认调度");
            } finally {
                app.close();
            }
        }
    }

    @Test
    void 上游转发器重建后分流规则自动恢复() throws Exception {
        try (UpstreamStubDnsServer designated = new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR);
             UpstreamStubDnsServer fallback = new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR);
             UpstreamStubDnsServer replacement = new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR)) {
            int udpPort = pickFreePort();
            Path configFile = writeConfig(udpPort,
                    List.of("127.0.0.1:" + fallback.port()),
                    List.of(Map.of("domainPattern", "*.routed.test",
                            "upstreamAddress", "127.0.0.1:" + designated.port(),
                            "timeoutMs", 2000)));
            DnsGatewayApplication app = buildApp(configFile);
            app.start();
            try {
                awaitRules(app, 1);
                // 保存 upstreams 触发整个转发器重建：新转发器必须重新应用分流规则，
                // 否则一次上游保存会把域名分流静默清空
                app.configManager().updateOverlay(Map.of("upstreams", List.of(
                        Map.of("address", "127.0.0.1:" + replacement.port(), "protocol", "UDP"))));
                awaitRules(app, 1);
                assertEquals(Rcode.NOERROR, queryUdp(udpPort, "a.routed.test"));
                assertEquals(1, designated.receivedCount(),
                        "转发器重建后分流规则必须仍然生效");
            } finally {
                app.close();
            }
        }
    }

    @Test
    void 指向自身监听地址的环路配置在保存层被拒绝() throws Exception {
        try (UpstreamStubDnsServer fallback = new UpstreamStubDnsServer(UpstreamStubDnsServer.Mode.NOERROR)) {
            int udpPort = pickFreePort();
            Path configFile = writeConfig(udpPort,
                    List.of("127.0.0.1:" + fallback.port()),
                    List.of(Map.of("domainPattern", "*.safe.test",
                            "upstreamAddress", "127.0.0.1:" + fallback.port(),
                            "timeoutMs", 2000)));
            DnsGatewayApplication app = buildApp(configFile);
            app.start();
            try {
                awaitRules(app, 1);
                // upstreamAddress 指向本网关 UDP 监听地址 → 环路，整体拒绝保存
                assertThrows(ConfigValidationException.class,
                        () -> app.configManager().updateOverlay(Map.of("domainRouting", List.of(
                                Map.of("domainPattern", "*.loop.test",
                                        "upstreamAddress", "127.0.0.1:" + udpPort)))));
                assertEquals(1, app.forwarder().domainMatcher().ruleCount(),
                        "被拒绝的配置不得影响已生效规则");
            } finally {
                app.close();
            }
        }
    }

    private static void awaitRules(DnsGatewayApplication app, int count)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + 5_000;
        while (System.currentTimeMillis() < deadline) {
            if (app.forwarder().domainMatcher().ruleCount() == count) {
                return;
            }
            Thread.sleep(20);
        }
        assertEquals(count, app.forwarder().domainMatcher().ruleCount(),
                "域名分流规则后台构建超时");
    }

    private static int queryUdp(int port, String qname) throws Exception {
        Record question = Record.newRecord(Name.fromConstantString(qname + "."),
                Type.A, DClass.IN);
        Message query = Message.newQuery(question);
        byte[] payload = query.toWire();
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(3_000);
            socket.send(new DatagramPacket(payload, payload.length,
                    new InetSocketAddress("127.0.0.1", port)));
            byte[] buffer = new byte[4096];
            DatagramPacket response = new DatagramPacket(buffer, buffer.length);
            socket.receive(response);
            return new Message(java.util.Arrays.copyOf(response.getData(),
                    response.getLength())).getHeader().getRcode();
        }
    }

    private DnsGatewayApplication buildApp(Path configFile) {
        return DnsGatewayApplication.builder()
                .configFiles(List.of(configFile))
                .ruleFilePath(tempDir.resolve("user-rules.tsv"))
                .gracePeriodMs(0)
                .build();
    }

    /** 配置：默认上游走 fallback 地址，domainRouting 条目以 Map 列表写入 YAML。 */
    private Path writeConfig(int udpPort, List<String> fallbackAddresses,
                             List<Map<String, Object>> routingRules) throws IOException {
        StringBuilder upstreams = new StringBuilder();
        for (String address : fallbackAddresses) {
            upstreams.append("  - address: ").append(address).append('\n')
                    .append("    protocol: UDP\n");
        }
        StringBuilder routing = new StringBuilder();
        if (!routingRules.isEmpty()) {
            routing.append("domainRouting:\n");
            for (Map<String, Object> rule : routingRules) {
                routing.append("  - domainPattern: '").append(rule.get("domainPattern")).append("'\n")
                        .append("    upstreamAddress: ").append(rule.get("upstreamAddress")).append('\n')
                        .append("    timeoutMs: ").append(rule.get("timeoutMs")).append('\n');
            }
        }
        Path configFile = tempDir.resolve("routing-config.yaml");
        Files.writeString(configFile, """
                server:
                  bindAddress: 127.0.0.1
                  udpPort: %d
                  tcpPort: 0
                upstreams:
                %s
                %s
                cache:
                  enabled: false
                logging:
                  queryLogEnabled: false
                web:
                  enabled: false
                """.formatted(udpPort, upstreams.toString().stripTrailing(),
                routing.toString().stripTrailing()), StandardCharsets.UTF_8);
        return configFile;
    }

    private static int pickFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }
}