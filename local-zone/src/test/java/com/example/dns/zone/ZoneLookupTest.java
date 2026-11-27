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

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ZoneLookupTest {

    private static DnsResponse resolve(ZoneView view, String qname, RecordType qtype) {
        ZoneData zone = view.zoneFor(qname);
        assertTrue(zone != null, "应属于本地 zone: " + qname);
        return view.resolve(zone, ZoneTestSupport.request("192.168.1.5", qname, qtype));
    }

    private static List<String> values(DnsResponse response, RecordType type) {
        return response.answers().stream()
                .filter(r -> r.type() == type)
                .map(ResolvedRecord::value)
                .toList();
    }

    @Test
    void 精确A与AAAA返回且AA为1(@TempDir Path dir) throws Exception {
        ZoneView view = ZoneTestSupport.view(dir, ZoneTestSupport.EXAMPLE_ZONE);

        DnsResponse a = resolve(view, "www.example.com", RecordType.A);
        assertEquals(DnsErrorCode.NOERROR, a.rcode());
        assertTrue(a.authoritative());
        assertEquals(List.of("192.0.2.10"), values(a, RecordType.A));

        DnsResponse aaaa = resolve(view, "www.example.com", RecordType.AAAA);
        assertEquals(1, values(aaaa, RecordType.AAAA).size());
        assertTrue(aaaa.authoritative());
    }

    @Test
    void 通配符命中后owner替换为真实QNAME(@TempDir Path dir) throws Exception {
        ZoneView view = ZoneTestSupport.view(dir, ZoneTestSupport.EXAMPLE_ZONE);

        DnsResponse response = resolve(view, "any.wild.example.com", RecordType.A);

        assertEquals(List.of("192.0.2.20"), values(response, RecordType.A));
        assertEquals("any.wild.example.com", response.answers().get(0).name());
        assertTrue(response.authoritative());
    }

    @Test
    void 通配符遵守closestEncloser不越级匹配(@TempDir Path dir) throws Exception {
        ZoneView view = ZoneTestSupport.view(dir, ZoneTestSupport.EXAMPLE_ZONE);

        // b.wild.example.com 存在，closest encloser 是它；*.wild.example.com 不应匹配其子域
        DnsResponse response = resolve(view, "a.b.wild.example.com", RecordType.A);
        assertEquals(DnsErrorCode.NXDOMAIN, response.rcode());
        assertTrue(response.authoritative());

        // x.y.wild.example.com 的中间名不存在，closest encloser 是 wild.example.com，通配符命中
        DnsResponse deeper = resolve(view, "x.y.wild.example.com", RecordType.A);
        assertEquals(List.of("192.0.2.20"), values(deeper, RecordType.A));
    }

    @Test
    void 名称存在但类型不存在返回NODATA(@TempDir Path dir) throws Exception {
        ZoneView view = ZoneTestSupport.view(dir, ZoneTestSupport.EXAMPLE_ZONE);

        DnsResponse response = resolve(view, "www.example.com", RecordType.TXT);
        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertTrue(response.answers().isEmpty());
        assertTrue(response.authoritative());
    }

    @Test
    void 名称不存在返回权威NXDOMAIN(@TempDir Path dir) throws Exception {
        ZoneView view = ZoneTestSupport.view(dir, ZoneTestSupport.EXAMPLE_ZONE);

        DnsResponse response = resolve(view, "nope.example.com", RecordType.A);
        assertEquals(DnsErrorCode.NXDOMAIN, response.rcode());
        assertTrue(response.authoritative());
    }

    @Test
    void 本地CNAME链展开为最终A(@TempDir Path dir) throws Exception {
        ZoneView view = ZoneTestSupport.view(dir, ZoneTestSupport.EXAMPLE_ZONE);

        DnsResponse response = resolve(view, "alias.example.com", RecordType.A);

        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertTrue(response.authoritative());
        assertEquals(List.of("www.example.com"), values(response, RecordType.CNAME));
        assertEquals(List.of("192.0.2.10"), values(response, RecordType.A));
        assertEquals(2, response.answers().size());
    }

    @Test
    void CNAME目标不在本地zone时只返回CNAME链(@TempDir Path dir) throws Exception {
        ZoneView view = ZoneTestSupport.view(dir, ZoneTestSupport.EXAMPLE_ZONE);

        DnsResponse response = resolve(view, "ext.example.com", RecordType.A);

        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertEquals(List.of("outside.example.net"), values(response, RecordType.CNAME));
        assertEquals(1, response.answers().size());
        assertTrue(response.authoritative());
    }

    @Test
    void CNAME环路返回SERVFAIL(@TempDir Path dir) throws Exception {
        String zone = """
                $TTL 60
                $ORIGIN example.com.
                loop1 IN CNAME loop2
                loop2 IN CNAME loop1
                """;
        ZoneView view = ZoneTestSupport.view(dir, zone);

        DnsResponse response = resolve(view, "loop1.example.com", RecordType.A);
        assertEquals(DnsErrorCode.SERVFAIL, response.rcode());
        assertTrue(response.authoritative());
    }

    @Test
    void CNAME超过最大深度返回SERVFAIL(@TempDir Path dir) throws Exception {
        String zone = """
                $TTL 60
                $ORIGIN example.com.
                c1 IN CNAME c2
                c2 IN CNAME c3
                c3 IN CNAME c4
                c4 IN CNAME c5
                c5 IN CNAME c6
                c6 IN CNAME www
                www IN A 192.0.2.10
                """;
        ZoneView view = ZoneTestSupport.view(dir, zone);

        DnsResponse response = resolve(view, "c1.example.com", RecordType.A);
        assertEquals(DnsErrorCode.SERVFAIL, response.rcode());
    }

    @Test
    void CNAME五跳以内正常展开(@TempDir Path dir) throws Exception {
        String zone = """
                $TTL 60
                $ORIGIN example.com.
                c1 IN CNAME c2
                c2 IN CNAME c3
                c3 IN CNAME c4
                c4 IN CNAME c5
                c5 IN CNAME www
                www IN A 192.0.2.10
                """;
        ZoneView view = ZoneTestSupport.view(dir, zone);

        DnsResponse response = resolve(view, "c1.example.com", RecordType.A);
        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertEquals(List.of("192.0.2.10"), values(response, RecordType.A));
        assertEquals(5, values(response, RecordType.CNAME).size());
    }

    @Test
    void CNAME查询本身不展开(@TempDir Path dir) throws Exception {
        ZoneView view = ZoneTestSupport.view(dir, ZoneTestSupport.EXAMPLE_ZONE);

        DnsResponse response = resolve(view, "alias.example.com", RecordType.CNAME);
        assertEquals(1, response.answers().size());
        assertEquals(RecordType.CNAME, response.answers().get(0).type());
    }

    @Test
    void 反向PTR查询(@TempDir Path dir) throws Exception {
        ParsedZoneFile parsed = ZoneTestSupport.parse(dir,
                "0.0.127.in-addr.arpa.zone", ZoneTestSupport.V4_ZONE);
        ZoneView view = ZoneView.build("default", null, List.of(parsed), new java.util.ArrayList<>());

        String qname = org.xbill.DNS.ReverseMap.fromAddress("127.0.0.1").toString();
        DnsRequest request = ZoneTestSupport.request("10.0.0.1", qname, RecordType.PTR);
        ZoneData zone = view.zoneFor(request.normalizedQname());
        DnsResponse response = view.resolve(zone, request);

        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertTrue(response.authoritative());
        assertEquals(List.of("localhost"), values(response, RecordType.PTR));
    }
}