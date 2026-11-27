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
import org.xbill.DNS.MXRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.TXTRecord;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ZoneFileEditorTest {

    @TempDir
    Path tempDir;

    private static Name origin(String zone) throws Exception {
        return Name.fromString(zone + ".");
    }

    @Test
    void 创建空区生成SOA与NS骨架() throws Exception {
        Path file = tempDir.resolve("example.com.zone");
        ZoneFileEditor.createEmpty(file, "example.com");

        List<Record> records = ZoneFileEditor.read(file, origin("example.com"));
        assertEquals(2, records.size());
        assertTrue(records.stream().anyMatch(r -> r.getType() == org.xbill.DNS.Type.SOA));
        assertTrue(records.stream().anyMatch(r -> r.getType() == org.xbill.DNS.Type.NS));
        String text = Files.readString(file);
        assertTrue(text.startsWith("$TTL "));
        assertTrue(text.contains("$ORIGIN example.com."));
    }

    @Test
    void 追加记录保留原有SOA与NS() throws Exception {
        Path file = tempDir.resolve("example.com.zone");
        ZoneFileEditor.createEmpty(file, "example.com");
        Name origin = origin("example.com");
        Name owner = ZoneFileEditor.toOwnerName("www", origin);
        Record a = ZoneFileEditor.newRecord(owner, "A", 300, "192.0.2.10", origin);

        List<Record> after = ZoneFileEditor.add(file, origin, a);

        assertEquals(3, after.size());
        assertTrue(after.stream().anyMatch(r -> r.getType() == org.xbill.DNS.Type.SOA));
        assertTrue(after.stream().anyMatch(r -> r.getType() == org.xbill.DNS.Type.NS));
        assertTrue(after.stream().anyMatch(r -> r.getType() == org.xbill.DNS.Type.A
                && r.rdataToString().equals("192.0.2.10")));
        List<Record> onDisk = ZoneFileEditor.read(file, origin);
        assertEquals(3, onDisk.size(), "写回文件必须包含完整数据集");
        assertTrue(Files.readString(file).contains("$TTL "));
    }

    @Test
    void 同类型多值可追加而重复值被拒绝() throws Exception {
        Path file = tempDir.resolve("example.com.zone");
        ZoneFileEditor.createEmpty(file, "example.com");
        Name origin = origin("example.com");
        Name owner = ZoneFileEditor.toOwnerName("www", origin);

        ZoneFileEditor.add(file, origin, ZoneFileEditor.newRecord(owner, "A", 300, "192.0.2.10", origin));
        ZoneFileEditor.add(file, origin, ZoneFileEditor.newRecord(owner, "A", 300, "192.0.2.11", origin));
        assertEquals(4, ZoneFileEditor.read(file, origin).size());

        assertThrows(IllegalArgumentException.class, () -> ZoneFileEditor.add(file, origin,
                ZoneFileEditor.newRecord(owner, "A", 300, "192.0.2.10", origin)));
    }

    @Test
    void CNAME与其它类型冲突被拒绝() throws Exception {
        Path file = tempDir.resolve("example.com.zone");
        ZoneFileEditor.createEmpty(file, "example.com");
        Name origin = origin("example.com");
        Name owner = ZoneFileEditor.toOwnerName("www", origin);
        ZoneFileEditor.add(file, origin, ZoneFileEditor.newRecord(owner, "A", 300, "192.0.2.10", origin));

        assertThrows(IllegalArgumentException.class, () -> ZoneFileEditor.add(file, origin,
                ZoneFileEditor.newRecord(owner, "CNAME", 300, "target.example.com", origin)));
    }

    @Test
    void 删除记录保留其余记录且无临时文件残留() throws Exception {
        Path file = tempDir.resolve("example.com.zone");
        ZoneFileEditor.createEmpty(file, "example.com");
        Name origin = origin("example.com");
        Name owner = ZoneFileEditor.toOwnerName("www", origin);
        ZoneFileEditor.add(file, origin, ZoneFileEditor.newRecord(owner, "A", 300, "192.0.2.10", origin));

        List<Record> after = ZoneFileEditor.delete(file, origin, owner, RecordType.A.code());

        assertEquals(2, after.size());
        assertTrue(after.stream().noneMatch(r -> r.getType() == org.xbill.DNS.Type.A));
        try (var stream = Files.list(tempDir)) {
            assertFalse(stream.anyMatch(p -> p.getFileName().toString().contains(".tmp-")),
                    "原子写完成后不应残留临时文件");
        }
    }

    @Test
    void 创建反向区骨架可用() throws Exception {
        Path file = tempDir.resolve("0.0.127.in-addr.arpa.zone");
        ZoneFileEditor.createEmpty(file, "0.0.127.in-addr.arpa");

        List<Record> records = ZoneFileEditor.read(file, origin("0.0.127.in-addr.arpa"));
        assertEquals(2, records.size());
        assertTrue(records.stream().anyMatch(r -> r.getType() == org.xbill.DNS.Type.SOA));
    }

    @Test
    void CIDR转换为视图目录名并清零主机位() {
        assertEquals("v4_192.168.1.0_24", ZoneFileEditor.viewNameFromCidr("192.168.1.0/24"));
        assertEquals("v4_192.168.1.0_24", ZoneFileEditor.viewNameFromCidr("192.168.1.5/24"));

        String v6 = ZoneFileEditor.viewNameFromCidr("2001:db8::/32");
        assertTrue(v6.startsWith("v6_2001_db8_"), v6);
        assertTrue(v6.endsWith("_32"), v6);
    }

    @Test
    void 非法Zone名与CIDR被拒绝() {
        assertThrows(IllegalArgumentException.class,
                () -> ZoneFileEditor.normalizeZoneName("../evil.com"));
        assertThrows(IllegalArgumentException.class,
                () -> ZoneFileEditor.normalizeZoneName("bad name.com"));
        assertThrows(IllegalArgumentException.class,
                () -> ZoneFileEditor.viewNameFromCidr("192.168.1.0/33"));
        assertThrows(IllegalArgumentException.class,
                () -> ZoneFileEditor.viewNameFromCidr("not-a-cidr"));
    }

    @Test
    void TXT带空格正确写入并回读() throws Exception {
        Path file = tempDir.resolve("example.com.zone");
        ZoneFileEditor.createEmpty(file, "example.com");
        Name origin = origin("example.com");
        Name owner = ZoneFileEditor.toOwnerName("txt", origin);
        String content = "v=spf1 include:_spf.google.com ~all";
        ZoneFileEditor.add(file, origin,
                ZoneFileEditor.newRecord(owner, "TXT", 300, content, origin));

        String text = Files.readString(file);
        assertTrue(text.contains("\"v=spf1 include:_spf.google.com ~all\""),
                "TXT 写入文件必须用双引号包裹: " + text);
        List<Record> records = ZoneFileEditor.read(file, origin);
        TXTRecord txt = (TXTRecord) records.stream()
                .filter(r -> r.getType() == org.xbill.DNS.Type.TXT)
                .findFirst().orElseThrow();
        assertTrue(txt.getStrings().stream()
                        .anyMatch(item -> String.valueOf(item).contains("v=spf1")),
                "回读 TXT 内容应保留空格: " + txt.getStrings());
    }

    @Test
    void TXT内部双引号被转义() throws Exception {
        Path file = tempDir.resolve("example.com.zone");
        ZoneFileEditor.createEmpty(file, "example.com");
        Name origin = origin("example.com");
        Name owner = ZoneFileEditor.toOwnerName("quote", origin);
        ZoneFileEditor.add(file, origin,
                ZoneFileEditor.newRecord(owner, "TXT", 300, "He said \"hello\"", origin));

        String text = Files.readString(file);
        assertTrue(text.contains("\"He said \\\"hello\\\"\""),
                "TXT 内部双引号必须转义: " + text);
    }

    @Test
    void MX合法格式补全FQDN() throws Exception {
        Name origin = origin("example.com");
        Name owner = ZoneFileEditor.toOwnerName("@", origin);

        MXRecord mx = (MXRecord) ZoneFileEditor.newRecord(owner, "MX", 300,
                "10 mail.example.com", origin);

        assertEquals(10, mx.getPriority());
        assertEquals("mail.example.com.", mx.getTarget().toString());
        assertEquals("10 mail.example.com.", mx.rdataToString());
    }

    @Test
    void MX非法格式被拒绝() throws Exception {
        Name origin = origin("example.com");
        Name owner = ZoneFileEditor.toOwnerName("@", origin);

        assertThrows(IllegalArgumentException.class,
                () -> ZoneFileEditor.newRecord(owner, "MX", 300, "mail.example.com", origin));
        assertThrows(IllegalArgumentException.class,
                () -> ZoneFileEditor.newRecord(owner, "MX", 300, "-1 mail.example.com", origin));
        assertThrows(IllegalArgumentException.class,
                () -> ZoneFileEditor.newRecord(owner, "MX", 300, "70000 mail.example.com", origin));
        assertThrows(IllegalArgumentException.class,
                () -> ZoneFileEditor.newRecord(owner, "MX", 300, "10", origin));
    }

    @Test
    void 按值精确删除同名同类型记录() throws Exception {
        Path file = tempDir.resolve("example.com.zone");
        ZoneFileEditor.createEmpty(file, "example.com");
        Name origin = origin("example.com");
        Name owner = ZoneFileEditor.toOwnerName("www", origin);
        ZoneFileEditor.add(file, origin,
                ZoneFileEditor.newRecord(owner, "A", 300, "192.0.2.10", origin));
        ZoneFileEditor.add(file, origin,
                ZoneFileEditor.newRecord(owner, "A", 300, "192.0.2.11", origin));
        ZoneFileEditor.add(file, origin,
                ZoneFileEditor.newRecord(owner, "A", 300, "192.0.2.12", origin));

        ZoneFileEditor.delete(file, origin, owner, RecordType.A.code(), "192.0.2.11");

        List<Record> after = ZoneFileEditor.read(file, origin);
        assertTrue(after.stream().anyMatch(r -> r.getType() == org.xbill.DNS.Type.A
                && r.rdataToString().equals("192.0.2.10")));
        assertTrue(after.stream().anyMatch(r -> r.getType() == org.xbill.DNS.Type.A
                && r.rdataToString().equals("192.0.2.12")));
        assertTrue(after.stream().noneMatch(r -> r.getType() == org.xbill.DNS.Type.A
                && r.rdataToString().equals("192.0.2.11")));
    }
}