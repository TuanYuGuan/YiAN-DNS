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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DnsConfigManagerTest {

    @TempDir
    Path tempDir;

    private Path writeYaml(String name, String content) throws Exception {
        Path file = tempDir.resolve(name);
        Files.writeString(file, content);
        return file;
    }

    private Path writeJson(String name, String content) throws Exception {
        Path file = tempDir.resolve(name);
        Files.writeString(file, content);
        return file;
    }

    @Test
    void 无用户源时全部默认值() throws Exception {
        DnsConfigManager manager = new DnsConfigManager();
        DnsConfig config = manager.load();
        assertEquals(53, config.server().udpPort());
        assertEquals("0.0.0.0", config.server().bindAddress());
        assertEquals(1, config.upstreams().size());
        assertEquals("223.5.5.5", config.upstreams().get(0).address());
        assertTrue(config.cache().enabled());
        assertEquals(100_000, config.cache().maxEntries());
        assertEquals(60, config.cache().negativeTtlSeconds());
        assertEquals("INFO", config.logging().level());
        assertEquals(8080, config.web().port());
    }

    @Test
    void 用户配置覆盖单字段其余回退默认() throws Exception {
        Path yaml = writeYaml("user.yaml", """
                server:
                  udpPort: 5353
                """);
        DnsConfig config = DnsConfigManager.fromFiles(yaml).load();
        assertEquals(5353, config.server().udpPort());
        assertEquals(53, config.server().tcpPort());
        assertEquals("0.0.0.0", config.server().bindAddress());
    }

    @Test
    void 内置用户插件三层分层合并() throws Exception {
        Path yaml = writeYaml("layer1.yaml", """
                server:
                  udpPort: 5353
                  tcpPort: 5354
                cache:
                  maxEntries: 1000
                """);
        Path json = writeJson("layer2.json", """
                {"server":{"udpPort":5300},"web":{"port":9091}}
                """);
        DnsConfig config = DnsConfigManager.fromFiles(yaml, json).load();
        assertEquals(5300, config.server().udpPort());
        assertEquals(5354, config.server().tcpPort());
        assertEquals(1000, config.cache().maxEntries());
        assertEquals(300, config.cache().defaultTtlSeconds());
        assertEquals(9091, config.web().port());
    }

    @Test
    void 完整段映射() throws Exception {
        Path yaml = writeYaml("full.yaml", """
                upstreams:
                  - address: 9.9.9.9
                    protocol: UDP
                    weight: 3            # 已废弃的手动权重，旧配置键应被忽略
                filter:
                  blocklists: [b1.txt, b2.txt]
                  allowlists: [a1.txt]
                  rewrites: [r1.txt]
                  clients:
                    - client: 10.0.0.0/8
                      blocklists: [kid.txt]
                cache:
                  enabled: false
                logging:
                  queryLogEnabled: false
                  level: DEBUG
                web:
                  enabled: false
                plugins:
                  demo:
                    key: value
                """);
        DnsConfig config = DnsConfigManager.fromFiles(yaml).load();
        assertEquals(1, config.upstreams().size());
        assertEquals("9.9.9.9", config.upstreams().get(0).address());
        assertEquals("UDP", config.upstreams().get(0).protocol());
        Map<?, ?> upstreamNode = (Map<?, ?>) ((List<?>) config.toTree().get("upstreams")).get(0);
        assertFalse(upstreamNode.containsKey("weight"),
                "手动权重已废弃，toTree 不得再输出 weight");
        assertEquals(List.of("b1.txt", "b2.txt"), config.filter().blocklistPaths());
        assertEquals(List.of("a1.txt"), config.filter().allowlistPaths());
        assertEquals(List.of("r1.txt"), config.filter().rewritePaths());
        assertEquals(1, config.filter().clients().size());
        assertEquals("10.0.0.0/8", config.filter().clients().get(0).client());
        assertEquals(false, config.cache().enabled());
        assertEquals("DEBUG", config.logging().level());
        assertEquals(false, config.web().enabled());
        assertEquals(Map.of("key", "value"), config.plugins().get("demo"));
    }

    @Test
    void 非法端口校验失败() throws Exception {
        Path yaml = writeYaml("bad-port.yaml", """
                server:
                  udpPort: 99999
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        ConfigValidationException ex = assertThrows(ConfigValidationException.class, manager::load);
        assertTrue(ex.errors().stream().anyMatch(e -> e.path().equals("server.udpPort")));
    }

    @Test
    void 空上游列表校验失败() throws Exception {
        Path yaml = writeYaml("no-upstream.yaml", """
                upstreams: []
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        ConfigValidationException ex = assertThrows(ConfigValidationException.class, manager::load);
        assertTrue(ex.errors().stream().anyMatch(e -> e.path().equals("upstreams")));
    }

    @Test
    void 非法上游协议校验失败() throws Exception {
        Path yaml = writeYaml("bad-proto.yaml", """
                upstreams:
                  - address: 1.2.3.4
                    protocol: XXX
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        ConfigValidationException ex = assertThrows(ConfigValidationException.class, manager::load);
        assertTrue(ex.errors().stream().anyMatch(e -> e.path().contains("protocol")));
    }

    @Test
    void 校验失败不破坏当前配置() throws Exception {
        Path yaml = writeYaml("ok.yaml", """
                server:
                  udpPort: 5353
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.load();
        assertEquals(5353, manager.current().server().udpPort());

        Files.writeString(yaml, """
                server:
                  udpPort: -1
                """);
        assertThrows(ConfigValidationException.class, manager::load);
        assertEquals(5353, manager.current().server().udpPort());
    }

    @Test
    void 重载检测变更并按段通知() throws Exception {
        Path yaml = writeYaml("watch.yaml", """
                server:
                  udpPort: 5353
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.load();

        List<String> serverHits = new ArrayList<>();
        List<String> cacheHits = new ArrayList<>();
        List<String> allHits = new ArrayList<>();
        manager.addListener(DnsConfigManager.SECTION_SERVER, (s, c) -> serverHits.add(s));
        manager.addListener(DnsConfigManager.SECTION_CACHE, (s, c) -> cacheHits.add(s));
        manager.addListener(DnsConfigManager.SECTION_ALL, (s, c) -> allHits.add(s));

        Files.writeString(yaml, """
                server:
                  udpPort: 5300
                """);
        manager.reload();

        assertEquals(List.of("server"), serverHits);
        assertEquals(List.of(), cacheHits);
        assertEquals(List.of("*"), allHits);
        assertEquals(5300, manager.current().server().udpPort());
    }

    @Test
    void 无变更重载不通知() throws Exception {
        Path yaml = writeYaml("stable.yaml", """
                server:
                  udpPort: 5353
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.load();
        AtomicInteger hits = new AtomicInteger();
        manager.addListener(DnsConfigManager.SECTION_ALL, (s, c) -> hits.incrementAndGet());
        manager.reload();
        assertEquals(0, hits.get());
    }

    @Test
    void 运行时覆盖层更新与校验() throws Exception {
        DnsConfigManager manager = new DnsConfigManager();
        manager.load();
        manager.updateOverlay(Map.of("cache", Map.of("maxEntries", 1234)));
        assertEquals(1234, manager.current().cache().maxEntries());
        assertEquals(300, manager.current().cache().defaultTtlSeconds());

        AtomicReference<String> notified = new AtomicReference<>();
        manager.addListener(DnsConfigManager.SECTION_CACHE, (s, c) ->
                notified.set(String.valueOf(c.cache().maxEntries())));
        manager.updateOverlay(Map.of("cache", Map.of("maxEntries", 4321)));
        assertEquals("4321", notified.get());

        assertThrows(ConfigValidationException.class,
                () -> manager.updateOverlay(Map.of("server", Map.of("udpPort", 0))));
        assertEquals(53, manager.current().server().udpPort());
    }

    @Test
    void 覆盖层在重载后仍然生效() throws Exception {
        Path yaml = writeYaml("base.yaml", """
                server:
                  udpPort: 5353
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.load();
        manager.updateOverlay(Map.of("web", Map.of("port", 9999)));
        manager.reload();
        assertEquals(9999, manager.current().web().port());
        assertEquals(5353, manager.current().server().udpPort());
    }

    @Test
    void 保存配置写回文件并在重启后生效() throws Exception {
        Path yaml = writeYaml("persist.yaml", """
                server:
                  udpPort: 5353
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        manager.load();
        manager.updateOverlay(Map.of(
                "cache", Map.of("maxEntries", 4096),
                "logging", Map.of("retentionHours", 720),
                "server", Map.of("udpEnabled", false)));

        String written = Files.readString(yaml);
        assertTrue(written.contains("maxEntries"), "保存后应写入配置文件: " + written);

        DnsConfig restarted = DnsConfigManager.fromFiles(yaml).load();
        assertEquals(4096, restarted.cache().maxEntries());
        assertEquals(720, restarted.logging().retentionHours());
        assertFalse(restarted.server().udpEnabled());
        assertEquals(5353, restarted.server().udpPort(), "原有用户配置应保留");
    }

    @Test
    void 校验失败不写入配置文件() throws Exception {
        Path yaml = writeYaml("persist-invalid.yaml", """
                server:
                  udpPort: 5353
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        manager.load();
        String before = Files.readString(yaml);
        assertThrows(ConfigValidationException.class,
                () -> manager.updateOverlay(Map.of("server", Map.of("udpPort", 0))));
        assertEquals(before, Files.readString(yaml), "校验失败不得改写配置文件");
    }

    @Test
    void 保存到JSON配置按扩展名写回() throws Exception {
        Path json = writeJson("persist.json", """
                {"server": {"udpPort": 5354}}
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(json);
        manager.persistTo(json);
        manager.load();
        manager.updateOverlay(Map.of("web", Map.of("port", 9090)));

        String written = Files.readString(json);
        assertTrue(written.trim().startsWith("{"), "JSON 配置应写回 JSON: " + written);
        assertEquals(9090, DnsConfigManager.fromFiles(json).load().web().port());
        assertEquals(5354, DnsConfigManager.fromFiles(json).load().server().udpPort());
    }

    @Test
    void TLS最低版本默认TLS12且拒绝淘汰版本() throws Exception {
        DnsConfig defaults = DnsConfigManager.fromFiles(
                writeYaml("tls-default.yaml", "server:\n  udpPort: 5353\n")).load();
        assertEquals("TLSv1.2", defaults.server().tls().minVersion());

        DnsConfigManager legacy = DnsConfigManager.fromFiles(writeYaml("tls-legacy.yaml", """
                server:
                  udpPort: 5353
                  tls:
                    minVersion: TLSv1.1
                """));
        ConfigValidationException error = assertThrows(ConfigValidationException.class, legacy::load);
        assertTrue(error.errors().stream().anyMatch(e -> e.path().equals("server.tls.minVersion")),
                "应明确拒绝 TLSv1.1: " + error.errors());
    }

    @Test
    void TLS13最低版本可保存并重启生效() throws Exception {
        Path yaml = writeYaml("tls13.yaml", "server:\n  udpPort: 5353\n");
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        manager.load();
        manager.updateOverlay(Map.of("server", Map.of("tls", Map.of("minVersion", "TLSv1.3"))));
        assertEquals("TLSv1.3", DnsConfigManager.fromFiles(yaml).load().server().tls().minVersion());
    }

    @Test
    void 老旧客户端兼容默认关闭并可持久化开启() throws Exception {
        Path yaml = writeYaml("legacy-default.yaml", "server:\n  udpPort: 5353\n");
        assertFalse(DnsConfigManager.fromFiles(yaml).load().server().tls().legacyRsaCompat(),
                "默认必须关闭 TLS_RSA_* 兼容");

        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        manager.load();
        manager.updateOverlay(Map.of("server", Map.of("tls", Map.of("legacyRsaCompat", true))));

        String written = Files.readString(yaml);
        assertTrue(written.contains("legacyRsaCompat"), "兼容开关应写回配置文件: " + written);
        assertTrue(DnsConfigManager.fromFiles(yaml).load().server().tls().legacyRsaCompat());
    }

    @Test
    void TLS13不允许开启老旧客户端兼容() throws Exception {
        DnsConfigManager manager = DnsConfigManager.fromFiles(writeYaml("legacy-tls13.yaml", """
                server:
                  udpPort: 5353
                  tls:
                    minVersion: TLSv1.3
                    legacyRsaCompat: true
                """));
        ConfigValidationException error = assertThrows(ConfigValidationException.class, manager::load);
        assertTrue(error.errors().stream()
                        .anyMatch(e -> e.path().equals("server.tls.legacyRsaCompat")),
                "TLS 1.3 不应允许 RSA 密钥交换兼容: " + error.errors());
    }

    @Test
    void 插件配置访问() throws Exception {
        Path yaml = writeYaml("plugins.yaml", """
                plugins:
                  example-filter:
                    enableStats: true
                    topN: 20
                    nested:
                      deep: 7
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.load();
        assertEquals("true", manager.getString("plugins.example-filter.enableStats"));
        assertEquals(20, manager.getInt("plugins.example-filter.topN", -1));
        Map<String, String> subset = manager.subset("plugins.example-filter");
        assertEquals("20", subset.get("topN"));
        assertEquals("7", subset.get("nested.deep"));
        assertEquals("fallback", manager.getString("plugins.none.key", "fallback"));
    }

    @Test
    void 作为DnsConfigProvider读取内置键() throws Exception {
        Path yaml = writeYaml("provider.yaml", """
                server:
                  udpPort: 5353
                cache:
                  defaultTtlSeconds: 120
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.load();
        assertEquals("5353", manager.getString("server.udpPort"));
        assertEquals(120, manager.getLong("cache.defaultTtlSeconds", -1));
        assertEquals("config-manager", manager.getName());
    }

    @Test
    void 示例配置端到端加载() throws Exception {
        Path example = Path.of("config.example.yaml");
        DnsConfigManager manager = DnsConfigManager.fromFiles(example);
        DnsConfig config = manager.load();
        assertEquals(53, config.server().udpPort());
        assertEquals(3, config.upstreams().size());
        assertEquals(2, config.filter().blocklistPaths().size());
        assertEquals("192.168.2.0/24", config.filter().clients().get(0).client());
        assertEquals(8080, config.web().port());
        assertEquals(20, manager.getInt("plugins.example-filter.topN", -1));
    }

    @Test
    void 查询日志新字段默认值() throws Exception {
        DnsConfig config = DnsConfigManager.fromFiles(writeYaml("empty.yaml", "server:\n  udpPort: 53\n")).load();
        assertEquals(100_000, config.logging().maxEntries());
        assertEquals(8_192, config.logging().bufferSize());
        assertEquals("JSONL", config.logging().storageType());
        assertEquals(168, config.logging().retentionHours());
        assertEquals("data", config.storage().dataDir());
    }

    @Test
    void 保留时长小时存储与天数兼容换算() throws Exception {
        DnsConfig hours = DnsConfigManager.fromFiles(writeYaml("retention-hours.yaml", """
                logging:
                  retentionHours: 720
                """)).load();
        assertEquals(720, hours.logging().retentionHours(), "自定义小时数应原样存储");

        DnsConfig days = DnsConfigManager.fromFiles(writeYaml("retention-days.yaml", """
                logging:
                  retentionDays: 30
                """)).load();
        assertEquals(720, days.logging().retentionHours(), "旧 retentionDays=30 应换算为 720 小时存储");


        assertEquals("30 天", RetentionFormatter.format(720));
        assertEquals("1 天", RetentionFormatter.format(24));
        assertEquals("1 天", RetentionFormatter.format(12), "不足一天按一天显示");
        assertEquals("90 天", RetentionFormatter.format(2160));
        assertEquals("7 天", RetentionFormatter.format(168));
        assertEquals("1 天 6 小时", RetentionFormatter.format(30));
    }

    @Test
    void 存储目录配置映射() throws Exception {
        DnsConfig config = DnsConfigManager.fromFiles(writeYaml("storage.yaml", """
                storage:
                  dataDir: /var/lib/dns-gateway
                logging:
                  queryLogPath: querylog
                """)).load();
        assertEquals("/var/lib/dns-gateway", config.storage().dataDir());
        assertEquals("querylog", config.logging().queryLogPath());
        assertEquals("/var/lib/dns-gateway", config.toTree().get("storage") instanceof java.util.Map<?, ?> storage
                ? storage.get("dataDir") : null);
    }

    @Test
    void 旧查询日志路径前缀自动剥离() throws Exception {
        DnsConfig config = DnsConfigManager.fromFiles(writeYaml("legacy-path.yaml", """
                logging:
                  queryLogPath: data/querylog
                """)).load();
        assertEquals("querylog", config.logging().queryLogPath(),
                "旧 data/querylog 应剥前缀后相对 storage.dataDir 解析");
    }

    @Test
    void 查询日志新字段解析与存储类型校验() throws Exception {
        Path yaml = writeYaml("qlog.yaml", """
                logging:
                  maxEntries: 50000
                  bufferSize: 1024
                  storageType: memory
                """);
        DnsConfig config = DnsConfigManager.fromFiles(yaml).load();
        assertEquals(50_000, config.logging().maxEntries());
        assertEquals(1_024, config.logging().bufferSize());
        assertEquals("MEMORY", config.logging().storageType());

        Path bad = writeYaml("qlog-bad.yaml", """
                logging:
                  storageType: H2
                """);
        ConfigValidationException ex = assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(bad).load());
        assertTrue(ex.errors().stream().anyMatch(e -> e.path().equals("logging.storageType")));
    }

    @Test
    void 对外服务域名映射与默认值() throws Exception {
        assertEquals("", DnsConfigManager.fromFiles(
                writeYaml("no-hostname.yaml", "server:\n  udpPort: 53\n")).load()
                .server().hostname());

        DnsConfig config = DnsConfigManager.fromFiles(writeYaml("hostname.yaml", """
                server:
                  hostname: dns.example.com
                """)).load();
        assertEquals("dns.example.com", config.server().hostname());
        assertEquals("dns.example.com", config.toTree().get("server") instanceof java.util.Map<?, ?> server
                ? server.get("hostname") : null);
    }

    @Test
    void 非法对外服务域名校验失败() throws Exception {
        for (String bad : new String[]{"https://dns.example.com", "dns example com", "-bad.example.com", "dns..example.com"}) {
            Path yaml = writeYaml("bad-hostname.yaml", """
                    server:
                      hostname: "%s"
                    """.formatted(bad));
            ConfigValidationException ex = assertThrows(ConfigValidationException.class,
                    () -> DnsConfigManager.fromFiles(yaml).load(), "应拒绝非法域名: " + bad);
            assertTrue(ex.errors().stream().anyMatch(e -> e.path().equals("server.hostname")),
                    "应报 server.hostname 错误: " + bad);
        }
    }

    @Test
    void 单标签主机名合法() throws Exception {
        DnsConfig config = DnsConfigManager.fromFiles(writeYaml("lan-hostname.yaml", """
                server:
                  hostname: dns.lan
                """)).load();
        assertEquals("dns.lan", config.server().hostname());
    }

    @Test
    void 上游查询方式支持负载均衡趋势预测与并行请求() throws Exception {
        DnsConfigManager manager = new DnsConfigManager();
        DnsConfig defaults = manager.load();
        assertEquals("ROUND_ROBIN", defaults.upstream().strategy());

        manager.updateOverlay(Map.of("upstream", Map.of("strategy", "parallel")));
        assertEquals("PARALLEL", manager.current().upstream().strategy(),
                "配置值应规范化为大写枚举名");
        assertEquals("PARALLEL", ((Map<?, ?>) manager.current().toTree().get("upstream")).get("strategy"),
                "toTree 应输出规范化后的查询方式");

        manager.updateOverlay(Map.of("upstream", Map.of("strategy", "trend_prediction")));
        assertEquals("TREND_PREDICTION", manager.current().upstream().strategy(),
                "趋势预测配置值应规范化为大写枚举名");
        assertEquals("TREND_PREDICTION",
                ((Map<?, ?>) manager.current().toTree().get("upstream")).get("strategy"),
                "toTree 应输出趋势预测方式");
    }

    @Test
    void 旧上游查询方式自动归一为负载均衡() throws Exception {
        for (String legacy : new String[]{"SEQUENTIAL", "RANDOM", "PRIORITY", "FAILOVER", "sequential"}) {
            Path yaml = writeYaml("legacy-strategy.yaml", """
                    upstream:
                      strategy: %s
                    """.formatted(legacy));
            DnsConfig config = DnsConfigManager.fromFiles(yaml).load();
            assertEquals("ROUND_ROBIN", config.upstream().strategy(),
                    "旧策略应归一为负载均衡: " + legacy);
        }
    }

    @Test
    void 非法上游查询方式校验失败() throws Exception {
        Path yaml = writeYaml("bad-strategy.yaml", """
                upstream:
                  strategy: SOMETHING_ELSE
                """);
        ConfigValidationException ex = assertThrows(ConfigValidationException.class,
                () -> DnsConfigManager.fromFiles(yaml).load());
        assertTrue(ex.errors().stream().anyMatch(e -> e.path().equals("upstream.strategy")));
    }
}