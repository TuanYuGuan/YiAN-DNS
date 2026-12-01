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

package com.example.dns.core.codec;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.api.ResolvedRecord;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.PTRRecord;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.TXTRecord;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DnsjavaCodecTest {

    private final DnsjavaCodec codec = new DnsjavaCodec();

    @Test
    void 权威应答设置AA位() throws Exception {
        byte[] query = DnsQueryBuilder.build("www.example.com", RecordType.A);
        DnsResponse response = new DnsResponse("1", DnsErrorCode.NOERROR,
                List.of(new ResolvedRecord("www.example.com", RecordType.A, 60, "192.0.2.10")),
                false, null, 0, true);

        Message message = new Message(codec.encodeResponse(response, query));

        assertTrue(message.getHeader().getFlag(Flags.AA));
        ARecord answer = (ARecord) message.getSection(org.xbill.DNS.Section.ANSWER).get(0);
        assertEquals("192.0.2.10", answer.getAddress().getHostAddress());
    }

    @Test
    void 上游透传不设置AA位() throws Exception {
        byte[] query = DnsQueryBuilder.build("www.example.com", RecordType.A);
        DnsResponse response = new DnsResponse("1", DnsErrorCode.NOERROR,
                List.of(new ResolvedRecord("www.example.com", RecordType.A, 60, "192.0.2.10")),
                false, "8.8.8.8:53", 0, false);

        Message message = new Message(codec.encodeResponse(response, query));

        assertFalse(message.getHeader().getFlag(Flags.AA));
    }

    @Test
    void 编码PTR反向记录() throws Exception {
        byte[] query = DnsQueryBuilder.build("1.0.0.127.in-addr.arpa", RecordType.PTR);
        DnsResponse response = new DnsResponse("1", DnsErrorCode.NOERROR,
                List.of(new ResolvedRecord("1.0.0.127.in-addr.arpa", RecordType.PTR,
                        3600, "localhost")),
                false, null, 0, true);

        Message message = new Message(codec.encodeResponse(response, query));

        PTRRecord answer = (PTRRecord) message.getSection(org.xbill.DNS.Section.ANSWER).get(0);
        assertEquals("localhost.", answer.getTarget().toString());
    }

    @Test
    void 编码TXT多段记录() throws Exception {
        byte[] query = DnsQueryBuilder.build("example.com", RecordType.TXT);
        DnsResponse response = new DnsResponse("1", DnsErrorCode.NOERROR,
                List.of(new ResolvedRecord("example.com", RecordType.TXT, 3600,
                        "\"v=spf1 -all\" \"second\"")),
                false, null, 0, true);

        Message message = new Message(codec.encodeResponse(response, query));

        TXTRecord answer = (TXTRecord) message.getSection(org.xbill.DNS.Section.ANSWER).get(0);
        assertEquals(List.of("v=spf1 -all", "second"), answer.getStrings());
    }

    @Test
    void EDNS应答payload动态协商() throws Exception {
        // 客户端声明 1232：应答 OPT payload 必须等于客户端声明值，不得硬编码
        byte[] base = DnsQueryBuilder.build("www.example.com", RecordType.A);
        Message query = new Message(base);
        query.addRecord(new OPTRecord(1232, Rcode.NOERROR, 0),
                org.xbill.DNS.Section.ADDITIONAL);

        DnsResponse response = new DnsResponse("1", DnsErrorCode.NOERROR,
                List.of(new ResolvedRecord("www.example.com", RecordType.A, 60, "192.0.2.10")),
                false, null, 0, true);

        Message message = new Message(codec.encodeResponse(response, query.toWire()));

        OPTRecord opt = message.getOPT();
        assertNotNull(opt, "客户端携带 EDNS0 时应答应必须回 OPT");
        assertEquals(1232, opt.getPayloadSize(), "应答 OPT payload 必须与客户端声明一致");
    }

    @Test
    void EDNS声明超上限钳制到4096() throws Exception {
        // 恶意/异常客户端声明 8192：协商结果钳制到安全上限 4096（RFC 6891 §6.2.5）
        byte[] base = DnsQueryBuilder.build("www.example.com", RecordType.A);
        Message query = new Message(base);
        query.addRecord(new OPTRecord(8192, Rcode.NOERROR, 0),
                org.xbill.DNS.Section.ADDITIONAL);

        DnsResponse response = new DnsResponse("1", DnsErrorCode.NOERROR,
                List.of(new ResolvedRecord("www.example.com", RecordType.A, 60, "192.0.2.10")),
                false, null, 0, true);

        Message message = new Message(codec.encodeResponse(response, query.toWire()));

        assertEquals(4096, message.getOPT().getPayloadSize(),
                "声明超过 4096 必须钳制到安全上限");
    }

    @Test
    void 无EDNS查询不回OPT() throws Exception {
        // 经典客户端（无 OPT）不得收到 OPT 记录（既有行为回归）
        byte[] query = DnsQueryBuilder.build("www.example.com", RecordType.A);
        DnsResponse response = new DnsResponse("1", DnsErrorCode.NOERROR,
                List.of(new ResolvedRecord("www.example.com", RecordType.A, 60, "192.0.2.10")),
                false, null, 0, true);

        Message message = new Message(codec.encodeResponse(response, query));

        assertNull(message.getOPT(), "无 EDNS0 查询不得回 OPT");
        assertEquals(512, DnsjavaCodec.DEFAULT_EDNS_PAYLOAD, "经典上限常量必须为 512");
        assertEquals(4096, DnsjavaCodec.MAX_EDNS_PAYLOAD, "安全上限常量必须为 4096");
    }
}