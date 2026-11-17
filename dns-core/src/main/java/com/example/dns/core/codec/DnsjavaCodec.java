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
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.api.ResolvedRecord;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Header;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;

import java.io.IOException;
import java.net.InetAddress;

/**
 * 基于 dnsjava 的编解码实现：
 * Query 解析提取事务 id、域名、查询类型、RD 标志；
 * Response 构造回显 question，映射 rcode，编码 A/AAAA/CNAME 记录与 EDNS0 OPT。
 */
public final class DnsjavaCodec implements DnsCodec {

    @Override
    public DnsRequest decodeQuery(byte[] packet, String clientAddress, long receivedAtEpochMs) {
        Message query;
        try {
            query = new Message(packet);
        } catch (IOException e) {
            throw new IllegalArgumentException("无法解析 DNS 查询报文", e);
        }
        Record question = query.getQuestion();
        if (question == null) {
            throw new IllegalArgumentException("DNS 查询缺少 Question 段");
        }
        int headerId = query.getHeader().getID();
        return new DnsRequest(
                Integer.toUnsignedString(headerId),
                clientAddress,
                question.getName().toString(),
                RecordType.fromCode(question.getType()),
                query.getHeader().getFlag(Flags.RD),
                receivedAtEpochMs,
                packet);
    }

    @Override
    public byte[] encodeResponse(DnsResponse response, byte[] originalQuery) {
        Message query;
        try {
            query = new Message(originalQuery);
        } catch (IOException e) {
            throw new IllegalArgumentException("无法解析原始查询报文", e);
        }

        Message resp = new Message(query.getHeader().getID());
        Header header = resp.getHeader();
        header.setFlag(Flags.QR);
        if (query.getHeader().getFlag(Flags.RD)) {
            header.setFlag(Flags.RD);
        }
        header.setFlag(Flags.RA);
        header.setRcode(toRcode(response.rcode()));

        if (query.getQuestion() != null) {
            resp.addRecord(query.getQuestion(), Section.QUESTION);
        }
        for (ResolvedRecord record : response.answers()) {
            Record dnsRecord = toDnsRecord(record);
            if (dnsRecord != null) {
                resp.addRecord(dnsRecord, Section.ANSWER);
            }
        }
        if (query.getOPT() != null) {
            resp.addRecord(new OPTRecord(1232, Rcode.NOERROR, 0, 0), Section.ADDITIONAL);
        }
        return resp.toWire();
    }

    private Record toDnsRecord(ResolvedRecord record) {
        try {
            Name owner = name(record.name());
            return switch (record.type()) {
                case A -> new ARecord(owner, DClass.IN, record.ttl(),
                        InetAddress.getByName(record.value()));
                case AAAA -> new AAAARecord(owner, DClass.IN, record.ttl(),
                        InetAddress.getByName(record.value()));
                case CNAME -> new CNAMERecord(owner, DClass.IN, record.ttl(),
                        name(record.value()));
                default -> null;
            };
        } catch (IOException e) {
            return null;
        }
    }

    private Name name(String value) throws IOException {
        String dotted = value.endsWith(".") ? value : value + ".";
        return new Name(dotted);
    }

    private int toRcode(DnsErrorCode code) {
        return switch (code) {
            case NOERROR -> Rcode.NOERROR;
            case FORMERR -> Rcode.FORMERR;
            case SERVFAIL -> Rcode.SERVFAIL;
            case NXDOMAIN -> Rcode.NXDOMAIN;
            case NOTIMP -> Rcode.NOTIMP;
            case REFUSED, FILTERED -> Rcode.REFUSED;
            default -> Rcode.SERVFAIL;
        };
    }
}