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
        // 显式给一个不存在的用户源：sources 非空即跳过 CWD config.yaml 探测，
        // 隔离工作目录配置对“纯默认值”断言的干扰（缺失文件返回空树）。
        DnsConfigManager manager = DnsConfigManager.fromFiles(tempDir.resolve("isolated-absent.yaml"));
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
        assertTrue(config.upstreams().get(0).psk() == null,
                "UDP 条目无 psk，应归一为 null");
        Map<?, ?> upstreamNode = (Map<?, ?>) ((List<?>) config.toTree().get("upstreams")).get(0);
        assertFalse(upstreamNode.containsKey("weight"),
                "手动权重已废弃，toTree 不得再输出 weight");
        assertFalse(upstreamNode.containsKey("psk"), "无密钥条目不得输出 psk 键");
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

    /** YIANLINK 上游：psk 随条目解析，toTree 原样回写（Web 端保存不得丢密钥）。 */
    @Test
    void YIANLINK上游psk经解析与回写不丢失() throws Exception {
        Path yaml = writeYaml("yianlink-upstream.yaml", """
                upstreams:
                  - address: yianlink://192.0.2.5:6833
                    protocol: YIANLINK
                    psk: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
                  - address: 223.5.5.5
                    protocol: UDP
                """);
        DnsConfig config = DnsConfigManager.fromFiles(yaml).load();

        assertEquals("YIANLINK", config.upstreams().get(0).protocol());
        assertEquals("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
                config.upstreams().get(0).psk());
        assertTrue(config.upstreams().get(1).psk() == null);

        List<?> nodes = (List<?>) config.toTree().get("upstreams");
        Map<?, ?> first = (Map<?, ?>) nodes.get(0);
        assertEquals("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", first.get("psk"),
                "配置回写必须携带 psk，否则 Web 保存一次密钥即丢失");
        Map<?, ?> second = (Map<?, ?>) nodes.get(1);
        assertFalse(second.containsKey("psk"), "UDP 条目不得输出 psk 键");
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
                // v1.1.0-Beta3：retentionHours 已随 JSONL 通道删除，改用存活的统计窗口字段
                "logging", Map.of("statsRetentionHours", 48),
                "server", Map.of("udpEnabled", false)));

        String written = Files.readString(yaml);
        assertTrue(written.contains("maxEntries"), "保存后应写入配置文件: " + written);

        DnsConfig restarted = DnsConfigManager.fromFiles(yaml).load();
        assertEquals(4096, restarted.cache().maxEntries());
        assertEquals(48, restarted.logging().statsRetentionHours());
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
    void TLS最低版本默认TLS13且拒绝淘汰版本() throws Exception {
        DnsConfig defaults = DnsConfigManager.fromFiles(
                writeYaml("tls-default.yaml", "server:\n  udpPort: 5353\n")).load();
        assertEquals("TLSv1.3", defaults.server().tls().minVersion());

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

    /**
     * v1.1.0-Beta3：JSONL 通道移除后查询日志模型只剩内存参数与统计窗口；
     * 三档保留时长迁移到 storage 段（SQLite 生效）。
     */
    @Test
    void 查询日志新字段默认值() throws Exception {
        DnsConfig config = DnsConfigManager.fromFiles(writeYaml("empty.yaml", "server:\n  udpPort: 53\n")).load();
        assertEquals(100_000, config.logging().maxEntries());
        assertEquals(8_192, config.logging().bufferSize());
        assertEquals(24, config.logging().statsRetentionHours());
        assertEquals("data", config.storage().dataDir());
        assertEquals("30d", config.storage().statisticsRetention());
        assertEquals("7d", config.storage().queryLogRetention());
        assertEquals("90d", config.storage().auditLogRetention());
    }

    /**
     * 弃用兼容核心用例：旧 JSONL 字段（queryLogPath/storageType/retentionHours/retentionDays）
     * 残留在配置文件中必须加载成功（不抛校验异常），仅由 deprecatedLoggingKeys 检出供启动提示；
     * 新结构 toTree 不再输出这些键。
     */
    @Test
    void 旧JSONL渠道字段残留时静默忽略并被检测() throws Exception {
        Path yaml = writeYaml("legacy-jsonl.yaml", """
                logging:
                  queryLogPath: data/querylog
                  storageType: JSONL
                  retentionHours: 720
                  retentionDays: 30
                """);
        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        DnsConfig config = manager.load();

        java.util.Map<?, ?> loggingNode = (java.util.Map<?, ?>) config.toTree().get("logging");
        assertFalse(loggingNode.containsKey("queryLogPath"), "新结构不应输出已弃用字段");
        assertFalse(loggingNode.containsKey("storageType"), "新结构不应输出已弃用字段");
        assertFalse(loggingNode.containsKey("retentionHours"), "新结构不应输出已弃用字段");

        java.util.List<String> deprecated = manager.deprecatedLoggingKeys();
        assertTrue(deprecated.containsAll(java.util.List.of(
                "logging.queryLogPath", "logging.storageType",
                "logging.retentionHours", "logging.retentionDays")),
                "残留字段应全部被检出用于启动弃用提示: " + deprecated);

        // 干净配置不再报弃用键
        DnsConfigManager clean = DnsConfigManager.fromFiles(
                writeYaml("clean-logging.yaml", "logging:\n  maxEntries: 50000\n"));
        clean.load();
        assertTrue(clean.deprecatedLoggingKeys().isEmpty());
    }

    @Test
    void 存储目录配置映射() throws Exception {
        DnsConfig config = DnsConfigManager.fromFiles(writeYaml("storage.yaml", """
                storage:
                  dataDir: /var/lib/dns-gateway
                  queryLogRetention: 36h
                """)).load();
        assertEquals("/var/lib/dns-gateway", config.storage().dataDir());
        assertEquals("36h", config.storage().queryLogRetention());
        assertEquals("/var/lib/dns-gateway", config.toTree().get("storage") instanceof java.util.Map<?, ?> storage
                ? storage.get("dataDir") : null);
    }

    /** 旧 storageType 任意值（含曾经的非法值 H2）不再触发校验错误——字段已废弃被忽略。 */
    @Test
    void 查询日志内存参数解析且旧存储类型不再校验() throws Exception {
        Path yaml = writeYaml("qlog.yaml", """
                logging:
                  maxEntries: 50000
                  bufferSize: 1024
                  storageType: H2
                """);
        DnsConfig config = DnsConfigManager.fromFiles(yaml).load();
        assertEquals(50_000, config.logging().maxEntries());
        assertEquals(1_024, config.logging().bufferSize());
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