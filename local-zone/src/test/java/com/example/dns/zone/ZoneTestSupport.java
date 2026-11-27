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
import com.example.dns.api.RecordType;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** Zone 测试公共数据与工具。 */
final class ZoneTestSupport {

    static final String EXAMPLE_ZONE = """
            $TTL 3600
            $ORIGIN example.com.
            @   IN SOA ns1.example.com. admin.example.com. ( 1 3600 600 86400 300 )
                IN NS  ns1.example.com.
            www     IN A     192.0.2.10
            www     IN AAAA  2001:db8::10
            alias   IN CNAME www
            ext     IN CNAME outside.example.net.
            *.wild  IN A     192.0.2.20
            b.wild  IN A     192.0.2.30
            txt     IN TXT   "v=spf1 -all"
            mail    IN MX    10 mail.example.com.
            """;

    static final String V4_ZONE = """
            $TTL 3600
            $ORIGIN 0.0.127.in-addr.arpa.
            1 IN PTR localhost.
            """;

    static final String V6_ZONE = """
            $TTL 3600
            $ORIGIN 8.b.d.0.1.0.0.2.ip6.arpa.
            1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0 IN PTR host6.example.com.
            """;

    private ZoneTestSupport() {
    }

    static ParsedZoneFile parse(Path dir, String fileName, String content) throws IOException {
        Path file = dir.resolve(fileName);
        Files.writeString(file, content, StandardCharsets.UTF_8);
        return new ZoneFileParser().parse(file);
    }

    static ZoneView view(Path dir, String content) throws IOException {
        ParsedZoneFile parsed = parse(dir, "example.com.zone", content);
        return ZoneView.build(ViewDirectoryName.DEFAULT, null, List.of(parsed),
                new java.util.ArrayList<>());
    }

    static DnsRequest request(String clientIp, String qname, RecordType qtype) {
        String normalized = qname.endsWith(".") ? qname : qname + ".";
        return new DnsRequest("1", clientIp, normalized, qtype, true,
                System.currentTimeMillis(), new byte[0]);
    }
}