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

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.ReverseMap;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * IPv6 边界回归用例（B1/B3/B4 审计轮固化，2026-12-01）。
 *
 * <p>断言基线取自 JDK 21.0.13 + dnsjava 3.6.1 实测：
 * IPv6 文本一律小写非压缩（getHostAddress 与 rdataToString 对普通 v6 逐字符一致）；
 * {@code ::ffff:} 前缀在解析与视图匹配两侧均归一化为 IPv4。
 * 修复 B1 后 mapped AAAA 的 value 保持 {@code ::ffff:} 可回读形态（应答编码不再丢记录）。</p>
 */
class ZoneIpv6BoundaryAuditTest {

    private static final String V6_ARPA_ZONE = """
            $TTL 3600
            @ IN SOA ns1.8.b.d.0.1.0.0.2.ip6.arpa. admin.8.b.d.0.1.0.0.2.ip6.arpa. ( 1 3600 600 86400 600 )
              IN NS ns1.8.b.d.0.1.0.0.2.ip6.arpa.
            1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. IN PTR Host6.Example.COM.
            """;

    private static final String MIXED_V6_ZONE = """
            $TTL 3600
            $ORIGIN example.com.
            @ IN SOA ns1.example.com. admin.example.com. ( 1 3600 600 86400 600 )
              IN NS ns1.example.com.
            v6host IN AAAA 2001:DB8::1
            mapped IN AAAA ::ffff:192.168.1.1
            compat IN AAAA ::192.168.1.1
            """;

    @Test
    void reverseMapCanonicalName() throws Exception {
        assertEquals("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
                ReverseMap.fromAddress("2001:db8::1").toString());
    }

    @Test
    void ptrHitWithUppercaseAndTrailingDot(@TempDir Path dir) throws Exception {
        ParsedZoneFile parsed = writeAndParse(dir, "8.b.d.0.1.0.0.2.ip6.arpa.zone", V6_ARPA_ZONE);
        assertTrue(parsed.usable(), "arpa 区必须可用: " + parsed.problems());
        ZoneView view = ZoneView.build("default", null, List.of(parsed), new ArrayList<>());
        ZoneSnapshot snapshot = new ZoneSnapshot(view, List.of(),
                view.zoneCount(), view.recordCount(), 0L);

        DnsRequest request = new DnsRequest("1", "10.0.0.1",
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.B.D.0.1.0.0.2.IP6.ARPA.",
                RecordType.PTR, true, 0L, new byte[0]);
        Optional<DnsResponse> hit = snapshot.resolve(request);
        assertTrue(hit.isPresent(), "大写 arpa 查询必须命中（normalizedQname 小写化）");
        assertEquals("host6.example.com", hit.get().answers().get(0).value(),
                "PTR target 规范为小写无尾点");
        assertTrue(hit.get().authoritative());
    }

    @Test
    void importedMappedAaaaStaysReencodable(@TempDir Path dir) throws Exception {
        ParsedZoneFile parsed = writeAndParse(dir, "example.com.zone", MIXED_V6_ZONE);
        assertTrue(parsed.usable(), String.valueOf(parsed.problems()));
        ZoneView view = ZoneView.build("default", null, List.of(parsed), new ArrayList<>());

        ZoneRecord v6host = findRecord(view, "v6host.example.com");
        assertEquals("2001:db8:0:0:0:0:0:1", v6host.value(),
                "输入 2001:DB8::1 归一为小写未压缩（rdataToString 与旧输出逐字符一致，零回归）");

        ZoneRecord mapped = findRecord(view, "mapped.example.com");
        assertEquals("::ffff:192.168.1.1", mapped.value(),
                "B1 修复：mapped AAAA 保留 ::ffff: 形态，不再退化为点分 IPv4 文本");
        org.xbill.DNS.Record round = org.xbill.DNS.Record.fromString(
                org.xbill.DNS.Name.fromString("mapped.example.com."),
                org.xbill.DNS.Type.AAAA, org.xbill.DNS.DClass.IN, 300,
                mapped.value(), org.xbill.DNS.Name.root);
        assertEquals("::ffff:192.168.1.1", round.rdataToString(),
                "编码层回读必须无损（修复前此处必抛 TextParseException）");

        ZoneRecord compat = findRecord(view, "compat.example.com");
        assertEquals("0:0:0:0:0:0:c0a8:101", compat.value(),
                "IPv4-compat 以 16 字节 v6 形态落盘（写入面拦截见 web-admin 用例）");
    }

    @Test
    void scopeIdStrippedAndTextFormsMatchSameBytes() {
        IpAddress scoped = IpAddress.parseLiteral("fe80::1%dsl-5");
        assertNotNull(scoped);
        assertEquals(6, scoped.version());
        assertArrayEquals(IpAddress.parseLiteral("FE80::1").bytes(), scoped.bytes());
    }

    @Test
    void mappedNormalizesToV4ForViewMatching() {
        IpAddress mapped = IpAddress.parseLiteral("::ffff:192.168.1.100");
        assertEquals(4, mapped.version(), "mapped 归一化为 v4：双栈连接命中 v4_ 视图（设计意图）");
        assertEquals("192.168.1.100", IpAddress.parseLiteral("::ffff:c0a8:0164").toString());
    }

    @Test
    void compressedAndUncompressedViewDirNamesSharePrefixSemantics() {
        CidrBlock a = ViewDirectoryName.parse("v6_2001_db8__32");
        CidrBlock b = ViewDirectoryName.parse("v6_2001_db8_0_0_0_0_0_0_32");
        assertNotNull(a);
        assertNotNull(b);
        assertEquals(a.prefixLength(), b.prefixLength());
        assertArrayEquals(a.ip().bytes(), b.ip().bytes(),
                "两种目录形态解析为同一前缀，管理面按字节判重（B3 修复依赖本语义）");
        assertNotEquals(a, b,
            "IpAddress equals 对 byte[] 为引用语义，CIDR 判重禁用 equals");
        assertFalse(a.ip().equals(b.ip()));
    }

    @Test
    void v6CatchAllViewDoesNotServeMappedClients() {
        CidrBlock catchAll = ViewDirectoryName.parse("v6_0_0_0_0_0_0_0_0_0");
        assertNotNull(catchAll);
        ZoneView v6Only = ZoneView.build("v6_0_0_0_0_0_0_0_0_0", catchAll,
                List.of(), new ArrayList<>());
        ViewTree tree = ViewTree.build(List.of(v6Only));
        assertNull(tree.lookup("::ffff:192.168.1.100"),
                "mapped 归一化为 v4，IPv6 全域视图对其无效（回退 default，设计语义固化）");
        assertNotNull(tree.lookup("2001:db8::5"), "纯 IPv6 客户端命中 catch-all");
    }

    private static ZoneRecord findRecord(ZoneView view, String owner) {
        for (ZoneData zone : view.zones()) {
            for (RecordType type : List.of(RecordType.A, RecordType.AAAA)) {
                ZoneData.Lookup lookup = zone.lookup(owner, type);
                if (lookup instanceof ZoneData.Found found && !found.records().isEmpty()) {
                    return found.records().get(0);
                }
            }
        }
        throw new AssertionError("未找到记录: " + owner);
    }

    private static ParsedZoneFile writeAndParse(Path dir, String fileName, String content)
            throws IOException {
        Path file = dir.resolve(fileName);
        Files.writeString(file, content, StandardCharsets.UTF_8);
        return new ZoneFileParser().parse(file);
    }
}