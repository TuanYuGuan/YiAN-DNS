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

package com.example.dns.web.zone;

import com.example.dns.api.RecordType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ZoneFileEditor IPv6 边界回归用例（B1/B3/B4/C 审计轮固化，2026-12-01）。
 * 断言基线 JDK 21.0.13 + dnsjava 3.6.1 实测；compat 断言方向为 B4 修复后语义。
 */
class ZoneFileEditorIpv6AuditTest {

    private static final Name ORIGIN = mustParse("example.com.");
    private static final Name OWNER = mustParse("www.example.com.");

    private static Name mustParse(String text) {
        try {
            return Name.fromString(text);
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    // ===== B1：AAAA 值形态（写入口径与 valueOf 同源于 rdataToString） =====

    @Test
    void newAaaaRecordWritesLowercaseUncompressed() throws Exception {
        Record upper = ZoneFileEditor.newRecord(OWNER, "AAAA", 300, "2001:DB8::1", ORIGIN);
        assertTrue(upper.toString().contains("2001:db8:0:0:0:0:0:1"),
                "zone 文本为小写非压缩（BIND 合法）: " + upper);
    }

    // ===== A/AAAA 共存契约 =====

    @Test
    void aAndAaaaCoexistUnderSameOwner(@TempDir Path dir) throws Exception {
        Path file = seed(dir);
        ZoneFileEditor.add(file, ORIGIN,
                ZoneFileEditor.newRecord(OWNER, "A", 300, "192.0.2.1", ORIGIN));
        ZoneFileEditor.add(file, ORIGIN,
                ZoneFileEditor.newRecord(OWNER, "AAAA", 300, "2001:db8::1", ORIGIN));
        List<Record> records = ZoneFileEditor.read(file, ORIGIN);
        assertTrue(records.stream().anyMatch(r -> r.getType() == Type.A));
        assertTrue(records.stream().anyMatch(r -> r.getType() == Type.AAAA));
    }

    @Test
    void cnameStillRejectsAddressCoexistence(@TempDir Path dir) throws Exception {
        Path file = seed(dir);
        ZoneFileEditor.add(file, ORIGIN,
                ZoneFileEditor.newRecord(OWNER, "CNAME", 300, "target.example.com", ORIGIN));
        assertThrows(IllegalArgumentException.class, () -> ZoneFileEditor.add(file, ORIGIN,
                ZoneFileEditor.newRecord(OWNER, "AAAA", 300, "2001:db8::2", ORIGIN)));
    }

    // ===== C：TTL 继承（Editor 兜底 + zoneDefaultTtl 读取） =====

    @Test
    void newRecordKeepsDefaultFallbackWhenTtlNull() throws Exception {
        Record made = ZoneFileEditor.newRecord(
                mustParse("fb.example.com."), "AAAA", null, "2001:db8::6", ORIGIN);
        assertEquals(ZoneFileEditor.DEFAULT_TTL, made.getTTL());
    }

    @Test
    void zoneDefaultTtlReadsSoaMinimumAndNeverThrows(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("soa600.example.com.zone");
        Files.writeString(file, """
                $TTL 3600
                $ORIGIN soa600.example.com.
                @ IN SOA ns1.soa600.example.com. admin.soa600.example.com. ( 1 3600 600 86400 600 )
                """, StandardCharsets.UTF_8);
        Name soaOrigin = mustParse("soa600.example.com.");
        assertEquals(600, ZoneFileEditor.zoneDefaultTtl(file, soaOrigin),
                "缺省 TTL 必须继承本区 SOA Minimum=600");
        assertEquals(ZoneFileEditor.DEFAULT_TTL,
                ZoneFileEditor.zoneDefaultTtl(dir.resolve("missing.zone"), soaOrigin),
                "文件缺失静默回退 DEFAULT_TTL，绝不抛异常");
    }

    // ===== B4：AAAA 创建侧地址族守卫 =====

    @Test
    void mappedIpv6RejectedForAaaaCreatedViaUi() {
        assertThrows(IllegalArgumentException.class, () -> ZoneFileEditor.newRecord(
                OWNER, "AAAA", 300, "::ffff:192.168.1.1", ORIGIN));
    }

    @Test
    void compatibleIpv6RejectedForAaaa() {
        // B4 修复：::192.168.1.1（RFC 4291 §2.5.5.1 已废弃）拒绝写入
        assertThrows(IllegalArgumentException.class, () -> ZoneFileEditor.newRecord(
                OWNER, "AAAA", 300, "::192.168.1.1", ORIGIN));
    }

    @Test
    void loopbackAndUnspecifiedRemainCreatable() throws Exception {
        // B4 排除项：::1（回环）与 ::（未指定）不属于 compat 块，不得误杀
        Record loopback = ZoneFileEditor.newRecord(
                mustParse("lb.example.com."), "AAAA", 300, "::1", ORIGIN);
        assertTrue(loopback.toString().contains("0:0:0:0:0:0:0:1"), loopback.toString());
        Record unspecified = ZoneFileEditor.newRecord(
                mustParse("un.example.com."), "AAAA", 300, "::", ORIGIN);
        assertTrue(unspecified.toString().contains("0:0:0:0:0:0:0:0"), unspecified.toString());
    }

    // ===== B3：目录名 RFC 5952 压缩风格（round-trip 可被 ViewDirectoryName 解析） =====

    @Test
    void viewNameFromCidrUsesCompressedIpv6() {
        // 生成规则 = compactIpv6 输出按冒号→下划线替换后再拼 "_" + prefix，
        // 地址尾部 :: 与分隔符叠加为三下划线（ViewDirectoryName 右侧剥离 + 尾段补全双分支解析）
        assertEquals("v6_2001_db8___32", ZoneFileEditor.viewNameFromCidr("2001:db8::/32"));
        assertEquals("v6_2001_db8___32", ZoneFileEditor.viewNameFromCidr("2001:DB8:0:0:0:0:0:0/32"));
        assertEquals("v6_2001_db8___32", ZoneFileEditor.viewNameFromCidr("2001:db8:0:0:0:0:0:9/32"),
                "主机位清零后必须与已压缩入参同名");
        assertEquals("v6_fe80___64", ZoneFileEditor.viewNameFromCidr("fe80::/64"));
        assertEquals("v6_2001_db8_1_2___64", ZoneFileEditor.viewNameFromCidr("2001:db8:1:2:3:4::/64"));
        // 全零网络回退未压缩，保证 parse round-trip（::/0 catch-all 视图）
        assertEquals("v6_0_0_0_0_0_0_0_0_0", ZoneFileEditor.viewNameFromCidr("::/0"));
        // IPv4 不回归
        assertEquals("v4_192.168.1.0_24", ZoneFileEditor.viewNameFromCidr("192.168.1.5/24"));
    }

    @Test
    void generatedViewDirNameRoundTripsThroughParse() {
        String[] cidrs = {"2001:db8::/32", "fe80::/64", "::/0", "2001:db8:1:2:3:4::/64",
                "2001:db8:abcd::/128"};
        for (String cidr : cidrs) {
            String dir = ZoneFileEditor.viewNameFromCidr(cidr);
            com.example.dns.zone.CidrBlock back =
                    com.example.dns.zone.ViewDirectoryName.parse(dir);
            assertNotNull(back, "目录名必须可被解析: " + dir);
            assertEquals(dir, ZoneFileEditor.viewNameFromCidr(back.toString()),
                    "parse→再编码必须幂等: " + dir);
        }
    }

    // ===== 场景 2.2：PTR 值写回 =====

    @Test
    void ptrTargetForcedToFqdn(@TempDir Path dir) throws Exception {
        Path zone = dir.resolve("8.b.d.0.1.0.0.2.ip6.arpa.zone");
        Files.writeString(zone, """
                $TTL 3600
                $ORIGIN 8.b.d.0.1.0.0.2.ip6.arpa.
                @ IN SOA ns1.8.b.d.0.1.0.0.2.ip6.arpa. admin.8.b.d.0.1.0.0.2.ip6.arpa. ( 1 3600 600 86400 600 )
                """, StandardCharsets.UTF_8);
        Record ptr = ZoneFileEditor.newRecord(
                mustParse("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0"
                        + ".8.b.d.0.1.0.0.2.ip6.arpa."),
                "PTR", 300, "host.example.com", ORIGIN);
        assertTrue(ptr.toString().endsWith("host.example.com."),
                "PTR 目标必须转带尾点 FQDN: " + ptr);
        List<Record> out = ZoneFileEditor.add(zone,
                mustParse("8.b.d.0.1.0.0.2.ip6.arpa."), ptr);
        assertTrue(out.stream().anyMatch(r -> r.getType() == Type.PTR));
    }

    // ===== DDNS：updateAddressRecord 家族隔离 =====

    @Test
    void ddnsIpv6UpdateKeepsExistingARecord(@TempDir Path dir) throws Exception {
        Path file = seed(dir);
        ZoneFileEditor.add(file, ORIGIN,
                ZoneFileEditor.newRecord(OWNER, "A", 300, "192.0.2.1", ORIGIN));
        ZoneFileEditor.add(file, ORIGIN,
                ZoneFileEditor.newRecord(OWNER, "AAAA", 300, "2001:db8::1", ORIGIN));
        List<Record> out = ZoneFileEditor.updateAddressRecord(file, ORIGIN, OWNER,
                InetAddress.getByName("2001:db8::99"));
        assertEquals(1, out.stream().filter(r -> r.getType() == Type.A).count(),
                "更新 AAAA 不得清除同 owner 的 A 记录");
        assertEquals(1, out.stream().filter(r -> r.getType() == Type.AAAA).count());
    }

    @Test
    void ddnsOnlyIpv6WithARecordIsRejected(@TempDir Path dir) throws Exception {
        Path file = seed(dir);
        ZoneFileEditor.add(file, ORIGIN,
                ZoneFileEditor.newRecord(OWNER, "A", 300, "192.0.2.1", ORIGIN));
        assertThrows(IllegalArgumentException.class, () -> ZoneFileEditor.updateAddressRecord(
                file, ORIGIN, OWNER, InetAddress.getByName("2001:db8::5")));
    }

    // ===== B1 valueOf 口径（DTO 侧 mapped 不再退化） =====

    @Test
    void dtoValueForMappedAaaaStaysReadable(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("mappedv6.example.com.zone");
        Files.writeString(file, """
                $TTL 3600
                $ORIGIN mappedv6.example.com.
                @ IN SOA ns1.mappedv6.example.com. admin.mappedv6.example.com. ( 1 3600 600 86400 600 )
                m IN AAAA ::ffff:198.51.100.7
                """, StandardCharsets.UTF_8);
        Name origin = mustParse("mappedv6.example.com.");
        List<Record> records = ZoneFileEditor.read(file, origin);
        var dtos = ZoneFileEditor.toDtos(records, origin);
        var row = dtos.stream()
                .filter(d -> "m".equals(d.name()) && RecordType.AAAA.name().equals(d.type()))
                .findFirst().orElseThrow();
        assertEquals("::ffff:198.51.100.7", row.value(),
                "B1 修复：管理面 mapped AAAA 行值保持 ::ffff: 形态（编辑回路可重提交）");
    }

    private static Path seed(Path dir) throws Exception {
        Path file = dir.resolve("example.com.zone");
        Files.writeString(file, """
                $TTL 3600
                $ORIGIN example.com.
                @ IN SOA ns1.example.com. admin.example.com. ( 1 3600 600 86400 300 )
                  IN NS ns1.example.com.
                """, StandardCharsets.UTF_8);
        return file;
    }
}