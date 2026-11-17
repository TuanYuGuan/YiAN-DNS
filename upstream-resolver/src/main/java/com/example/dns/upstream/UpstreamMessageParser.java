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
import com.example.dns.api.RecordType;
import com.example.dns.api.ResolvedRecord;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.Message;
import org.xbill.DNS.MXRecord;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.PTRRecord;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.SOARecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.SRVRecord;
import org.xbill.DNS.TXTRecord;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * 上游原始应答报文 → 自有 DnsResponse 模型：
 * 映射 rcode（含扩展），提取 ANSWER 段 A/AAAA/CNAME/MX/TXT/NS/PTR/SOA/SRV 记录。
 */
public final class UpstreamMessageParser {

    public DnsResponse parse(byte[] wire, String requestId, String upstreamAddress, long elapsedMs) {
        Message message;
        try {
            message = new Message(wire);
        } catch (IOException e) {
            throw new IllegalArgumentException("无法解析上游应答报文", e);
        }
        DnsErrorCode rcode = mapRcode(message.getHeader().getRcode());
        List<ResolvedRecord> answers = new ArrayList<>();
        for (Record record : message.getSection(Section.ANSWER)) {
            ResolvedRecord resolved = toResolved(record);
            if (resolved != null) {
                answers.add(resolved);
            }
        }
        return new DnsResponse(requestId, rcode, answers, false, upstreamAddress, elapsedMs);
    }

    private ResolvedRecord toResolved(Record record) {
        String name = record.getName().toString();
        int ttl = (int) Math.min(record.getTTL(), Integer.MAX_VALUE);
        try {
            return switch (record) {
                case ARecord a -> new ResolvedRecord(name, RecordType.A, ttl,
                        a.getAddress().getHostAddress());
                case AAAARecord aaaa -> new ResolvedRecord(name, RecordType.AAAA, ttl,
                        aaaa.getAddress().getHostAddress());
                case CNAMERecord cname -> new ResolvedRecord(name, RecordType.CNAME, ttl,
                        cname.getTarget().toString());
                case MXRecord mx -> new ResolvedRecord(name, RecordType.MX, ttl,
                        mx.getPriority() + " " + mx.getTarget().toString());
                case TXTRecord txt -> new ResolvedRecord(name, RecordType.TXT, ttl,
                        String.join("", txt.getStrings()));
                case NSRecord ns -> new ResolvedRecord(name, RecordType.NS, ttl,
                        ns.getTarget().toString());
                case PTRRecord ptr -> new ResolvedRecord(name, RecordType.PTR, ttl,
                        ptr.getTarget().toString());
                case SOARecord soa -> new ResolvedRecord(name, RecordType.SOA, ttl,
                        soa.getHost().toString() + " " + soa.getAdmin().toString());
                case SRVRecord srv -> new ResolvedRecord(name, RecordType.SRV, ttl,
                        srv.getPriority() + " " + srv.getWeight() + " "
                                + srv.getPort() + " " + srv.getTarget().toString());
                default -> null;
            };
        } catch (RuntimeException e) {
            return null;
        }
    }

    private DnsErrorCode mapRcode(int rcode) {
        return switch (rcode) {
            case Rcode.NOERROR -> DnsErrorCode.NOERROR;
            case Rcode.FORMERR -> DnsErrorCode.FORMERR;
            case Rcode.SERVFAIL -> DnsErrorCode.SERVFAIL;
            case Rcode.NXDOMAIN -> DnsErrorCode.NXDOMAIN;
            case Rcode.NOTIMP -> DnsErrorCode.NOTIMP;
            case Rcode.REFUSED -> DnsErrorCode.REFUSED;
            default -> DnsErrorCode.UPSTREAM_FAILURE;
        };
    }
}