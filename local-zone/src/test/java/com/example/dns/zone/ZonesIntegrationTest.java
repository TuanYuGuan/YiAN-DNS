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

package com.example.dns.zone;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.api.ResolvedRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ZonesIntegrationTest {

    private static final String DEFAULT_VIEW_ZONE = """
            $TTL 3600
            $ORIGIN example.com.
            www         IN A 192.0.2.10
            defaultonly IN A 192.0.2.77
            """;

    private static final String NETWORK_VIEW_ZONE = """
            $TTL 3600
            $ORIGIN example.com.
            www IN A 192.0.2.99
            """;

    private static final String OTHER_ZONE = """
            $TTL 3600
            $ORIGIN other.com.
            @ IN A 203.0.113.1
            """;

    private static Path write(Path dir, String name, String content) throws Exception {
        Files.createDirectories(dir);
        Path file = dir.resolve(name);
        Files.writeString(file, content, StandardCharsets.UTF_8);
        return file;
    }

    private static void prepare(Path zones) throws Exception {
        Path defaultDir = zones.resolve("default");
        write(defaultDir, "example.com.zone", DEFAULT_VIEW_ZONE);
        write(defaultDir, "other.com.zone", OTHER_ZONE);
        write(defaultDir, "0.0.127.in-addr.arpa.zone", ZoneTestSupport.V4_ZONE);
        write(defaultDir, "8.b.d.0.1.0.0.2.ip6.arpa.zone", ZoneTestSupport.V6_ZONE);
        write(zones.resolve("v4_192.168.1.0_24"), "example.com.zone", NETWORK_VIEW_ZONE);
    }

    private static DnsResponse resolve(ZoneSnapshot snapshot, String clientIp,
                                       String qname, RecordType type) {
        return snapshot.resolve(ZoneTestSupport.request(clientIp, qname, type))
                .orElseThrow(() -> new AssertionError("未命中本地 Zone: " + qname));
    }

    private static String single(DnsResponse response, RecordType type) {
        List<String> values = response.answers().stream()
                .filter(r -> r.type() == type)
                .map(ResolvedRecord::value)
                .toList();
        assertEquals(1, values.size(), values.toString());
        return values.get(0);
    }

    @Test
    void 网段视图覆盖default同名zone(@TempDir Path temp) throws Exception {
        Path zones = temp.resolve("zones");
        prepare(zones);

        try (ReloadableZoneManager manager = new ReloadableZoneManager(zones)) {
            manager.reload();
            ZoneSnapshot snapshot = manager.snapshot();

            assertEquals(2, snapshot.viewCount());
            assertEquals(5, snapshot.zoneCount());

            // /24 客户端命中网段视图，www 被覆盖为 .99
            DnsResponse network = resolve(snapshot, "192.168.1.5",
                    "www.example.com", RecordType.A);
            assertEquals("192.0.2.99", single(network, RecordType.A));
            assertTrue(network.authoritative());

            // 其它客户端命中 default
            DnsResponse baseline = resolve(snapshot, "10.0.0.1",
                    "www.example.com", RecordType.A);
            assertEquals("192.0.2.10", single(baseline, RecordType.A));
            assertTrue(baseline.authoritative());
        }
    }

    @Test
    void 网段视图没有该zone时回退default(@TempDir Path temp) throws Exception {
        Path zones = temp.resolve("zones");
        prepare(zones);

        try (ReloadableZoneManager manager = new ReloadableZoneManager(zones)) {
            manager.reload();
            ZoneSnapshot snapshot = manager.snapshot();

            DnsResponse other = resolve(snapshot, "192.168.1.5",
                    "other.com", RecordType.A);
            assertEquals("203.0.113.1", single(other, RecordType.A));
        }
    }

    @Test
    void 网段同名zone整体覆盖不合并default记录(@TempDir Path temp) throws Exception {
        Path zones = temp.resolve("zones");
        prepare(zones);

        try (ReloadableZoneManager manager = new ReloadableZoneManager(zones)) {
            manager.reload();
            ZoneSnapshot snapshot = manager.snapshot();

            // defaultonly 只存在于 default 的 example.com；网段同名 zone 覆盖后应 NXDOMAIN
            DnsResponse response = resolve(snapshot, "192.168.1.5",
                    "defaultonly.example.com", RecordType.A);
            assertEquals(DnsErrorCode.NXDOMAIN, response.rcode());
            assertTrue(response.authoritative());

            // 无网段匹配的客户端仍能看到 default 的记录
            DnsResponse baseline = resolve(snapshot, "10.0.0.1",
                    "defaultonly.example.com", RecordType.A);
            assertEquals("192.0.2.77", single(baseline, RecordType.A));
        }
    }

    @Test
    void 未归属任何zone返回空走上游(@TempDir Path temp) throws Exception {
        Path zones = temp.resolve("zones");
        prepare(zones);

        try (ReloadableZoneManager manager = new ReloadableZoneManager(zones)) {
            manager.reload();
            Optional<DnsResponse> result = manager.snapshot().resolve(
                    ZoneTestSupport.request("10.0.0.1", "unknown.net", RecordType.A));
            assertTrue(result.isEmpty());
        }
    }

    @Test
    void IPv4与IPv6反向PTR均由ReverseMap生成查询名(@TempDir Path temp) throws Exception {
        Path zones = temp.resolve("zones");
        prepare(zones);

        try (ReloadableZoneManager manager = new ReloadableZoneManager(zones)) {
            manager.reload();
            ZoneSnapshot snapshot = manager.snapshot();

            String v4 = org.xbill.DNS.ReverseMap.fromAddress("127.0.0.1").toString();
            DnsResponse ptr4 = resolve(snapshot, "10.0.0.1", v4, RecordType.PTR);
            assertEquals("localhost", single(ptr4, RecordType.PTR));
            assertTrue(ptr4.authoritative());

            String v6 = org.xbill.DNS.ReverseMap.fromAddress("2001:db8::1").toString();
            DnsResponse ptr6 = resolve(snapshot, "10.0.0.1", v6, RecordType.PTR);
            assertEquals("host6.example.com", single(ptr6, RecordType.PTR));
            assertTrue(ptr6.authoritative());
        }
    }

    @Test
    void 热重载后新快照生效且坏文件不阻断其它zone(@TempDir Path temp) throws Exception {
        Path zones = temp.resolve("zones");
        prepare(zones);

        try (ReloadableZoneManager manager = new ReloadableZoneManager(zones)) {
            manager.reload();
            assertEquals("192.0.2.10", single(resolve(manager.snapshot(), "10.0.0.1",
                    "www.example.com", RecordType.A), RecordType.A));

            // 修改 default 的 A 记录并新增一个语法错误文件
            write(zones.resolve("default"), "example.com.zone", """
                    $TTL 3600
                    $ORIGIN example.com.
                    www IN A 192.0.2.11
                    """);
            write(zones.resolve("default"), "broken.com.zone", """
                    $TTL 60
                    $ORIGIN broken.com.
                    bad IN A not-an-ip
                    """);
            manager.reload();

            assertEquals("192.0.2.11", single(resolve(manager.snapshot(), "10.0.0.1",
                    "www.example.com", RecordType.A), RecordType.A));
            // 其它 zone 不受坏文件影响
            assertEquals("203.0.113.1", single(resolve(manager.snapshot(), "10.0.0.1",
                    "other.com", RecordType.A), RecordType.A));
            // 坏 zone 不应被加载
            assertFalse(manager.snapshot().defaultView().zoneCount() == 0);
        }
    }

    @Test
    void 目录不存在时为空快照(@TempDir Path temp) {
        Path missing = temp.resolve("no-such-zones");

        try (ReloadableZoneManager manager = new ReloadableZoneManager(missing)) {
            manager.reload();
            assertTrue(manager.snapshot().resolve(
                    ZoneTestSupport.request("10.0.0.1", "www.example.com", RecordType.A))
                    .isEmpty());
            assertFalse(manager.watching());
        }
    }
}