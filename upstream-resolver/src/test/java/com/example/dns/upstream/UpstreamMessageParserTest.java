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

package com.example.dns.upstream;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsResponse;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 上游应答解析器单测：A/AAAA/CNAME 提取、rcode 映射、answers 顺序。
 */
class UpstreamMessageParserTest {

    private final UpstreamMessageParser parser = new UpstreamMessageParser();

    @Test
    void parsesAAndCnameAnswers() throws Exception {
        Name qname = Name.fromConstantString("www.example.com.");
        Message message = new Message(0x1234);
        message.getHeader().setFlag(Flags.QR);
        message.getHeader().setFlag(Flags.RD);
        message.addRecord(TestRecords.question(qname, Type.A), Section.QUESTION);
        message.addRecord(new CNAMERecord(qname, DClass.IN, 300,
                Name.fromConstantString("example.com.")), Section.ANSWER);
        message.addRecord(new ARecord(Name.fromConstantString("example.com."), DClass.IN, 300,
                InetAddress.getByName("93.184.216.34")), Section.ANSWER);

        DnsResponse response = parser.parse(message.toWire(), "req-1", "8.8.8.8:53", 12);

        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertEquals("req-1", response.requestId());
        assertEquals("8.8.8.8:53", response.upstreamAddress());
        assertEquals(2, response.answers().size());
        assertEquals("CNAME", response.answers().get(0).type().name());
        assertEquals("A", response.answers().get(1).type().name());
        assertTrue(response.answers().get(1).value().contains("93.184.216.34"));
        assertEquals(300, response.answers().get(1).ttl());
    }

    @Test
    void parsesAaaaAnswer() throws Exception {
        Name qname = Name.fromConstantString("v6.example.com.");
        Message message = new Message(0x2222);
        message.getHeader().setFlag(Flags.QR);
        message.addRecord(TestRecords.question(qname, Type.AAAA), Section.QUESTION);
        message.addRecord(new AAAARecord(qname, DClass.IN, 60,
                InetAddress.getByName("2001:db8::1")), Section.ANSWER);

        DnsResponse response = parser.parse(message.toWire(), "req-2", "1.1.1.1:53", 5);

        assertEquals(DnsErrorCode.NOERROR, response.rcode());
        assertEquals(1, response.answers().size());
        assertEquals("AAAA", response.answers().getFirst().type().name());
        assertTrue(response.answers().getFirst().value().contains("2001:db8"));
    }

    @Test
    void mapsNxdomainRcode() throws IOException {
        Name qname = Name.fromConstantString("missing.example.com.");
        Message message = new Message(0x3333);
        message.getHeader().setFlag(Flags.QR);
        message.getHeader().setRcode(Rcode.NXDOMAIN);
        message.addRecord(TestRecords.question(qname, Type.A), Section.QUESTION);

        DnsResponse response = parser.parse(message.toWire(), "req-3", "9.9.9.9:53", 3);

        assertEquals(DnsErrorCode.NXDOMAIN, response.rcode());
        assertTrue(response.answers().isEmpty());
    }

    @Test
    void mapsServfailRcode() throws IOException {
        Message message = new Message(0x4444);
        message.getHeader().setFlag(Flags.QR);
        message.getHeader().setRcode(Rcode.SERVFAIL);

        DnsResponse response = parser.parse(message.toWire(), "req-4", "9.9.9.9:53", 3);

        assertEquals(DnsErrorCode.SERVFAIL, response.rcode());
    }
}