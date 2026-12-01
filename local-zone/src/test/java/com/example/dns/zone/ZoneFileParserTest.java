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

import com.example.dns.api.RecordType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ZoneFileParserTest {

    @Test
    void 解析标准BIND指令与记录(@TempDir Path dir) throws Exception {
        ParsedZoneFile parsed = ZoneTestSupport.parse(dir, "example.com.zone",
                ZoneTestSupport.EXAMPLE_ZONE);

        assertEquals("example.com", parsed.zoneName());
        assertTrue(parsed.usable());
        assertTrue(parsed.problems().isEmpty(), parsed.problems().toString());
        assertTrue(parsed.records().stream().anyMatch(r ->
                r.type() == RecordType.A && r.owner().equals("www.example.com")
                        && r.value().equals("192.0.2.10")));
        assertTrue(parsed.records().stream().anyMatch(r ->
                r.type() == RecordType.AAAA && r.owner().equals("www.example.com")));
        assertTrue(parsed.records().stream().anyMatch(r ->
                r.type() == RecordType.CNAME && r.owner().equals("alias.example.com")
                        && r.value().equals("www.example.com")));
        assertTrue(parsed.records().stream().anyMatch(r ->
                r.type() == RecordType.TXT && r.owner().equals("txt.example.com")
                        && r.value().contains("v=spf1 -all")));
        assertTrue(parsed.records().stream().anyMatch(r ->
                r.owner().equals("*.wild.example.com")));
    }

    @Test
    void 单行毒化跳过且其余记录保留(@TempDir Path dir) throws Exception {
        String broken = """
                $TTL 3600
                $ORIGIN example.com.
                bad IN A not-an-ip
                www IN A 192.0.2.10
                """;
        ParsedZoneFile parsed = ZoneTestSupport.parse(dir, "example.com.zone", broken);

        // 2026-12-01 超长 TXT 毒化修复：单行解析失败跳过该行并记 problems，
        // 其余记录照常服务；不再整文件失败清空整个 Zone（全域 NXDOMAIN 锁死）。
        assertTrue(parsed.usable());
        assertEquals(1, parsed.records().size());
        assertEquals(RecordType.A, parsed.records().get(0).type());
        assertEquals("www.example.com", parsed.records().get(0).owner());
        assertTrue(parsed.problems().stream().anyMatch(p -> p.contains("解析失败已跳过")));
    }

    @Test
    void 超长TXT坏行跳过且其余记录保留(@TempDir Path dir) throws Exception {
        // 单 character-string 300 字节：RFC 1035 §3.3.1 上限 255，dnsjava 解析必抛
        String oversized = "x".repeat(300);
        String zone = "$TTL 3600\n"
                + "$ORIGIN example.com.\n"
                + "@ IN SOA ns1.example.com. admin.example.com. ( 1 3600 600 86400 300 )\n"
                + "bad IN TXT \"" + oversized + "\"\n"
                + "good IN A 192.0.2.10\n";
        ParsedZoneFile parsed = ZoneTestSupport.parse(dir, "example.com.zone", zone);

        assertTrue(parsed.usable(), "坏行不得清空整个 Zone");
        assertTrue(parsed.records().stream().anyMatch(r ->
                r.type() == RecordType.A && r.owner().equals("good.example.com")),
                "坏行之后的记录必须保留");
        assertTrue(parsed.records().stream().noneMatch(r -> r.type() == RecordType.TXT),
                "毒化 TXT 必须被跳过");
        assertTrue(parsed.problems().stream().anyMatch(p -> p.contains("解析失败已跳过")),
                "必须记录坏行警告");
    }

    @Test
    void 未知记录类型跳过但保留其余记录(@TempDir Path dir) throws Exception {
        String zone = """
                $TTL 3600
                $ORIGIN example.com.
                www IN A 192.0.2.10
                x   IN CAA 0 issue "letsencrypt.org"
                """;
        ParsedZoneFile parsed = ZoneTestSupport.parse(dir, "example.com.zone", zone);

        assertTrue(parsed.usable());
        assertEquals(1, parsed.records().size());
        assertEquals(RecordType.A, parsed.records().get(0).type());
        assertTrue(parsed.problems().stream().anyMatch(p -> p.contains("不支持的记录类型")));
    }

    @Test
    void 文件名推导origin并识别SOA(@TempDir Path dir) throws Exception {
        String zone = """
                $TTL 300
                @ IN SOA ns1.example.org. admin.example.org. ( 1 300 60 3600 60 )
                @ IN NS ns1.example.org.
                """;
        ParsedZoneFile parsed = ZoneTestSupport.parse(dir, "example.org.zone", zone);

        assertEquals("example.org", parsed.zoneName());
        assertTrue(parsed.usable());
    }
}