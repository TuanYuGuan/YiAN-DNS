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


/**
 * 基于 dnsjava 的编解码实现：
 * Query 解析提取事务 id、域名、查询类型、RD 标志；
 * Response 构造回显 question，映射 rcode，编码 A/AAAA/CNAME 记录与 EDNS0 OPT。
 */
public final class DnsjavaCodec implements DnsCodec {

    /**
     * EDNS0 UDP payload size 安全上限（RFC 6891 §6.2.5）：
     * 应答 OPT 与 UDP 出口截断判定统一取 {@code min(客户端声明, 4096)}，
     * 防止恶意客户端声明 65535 诱导服务器发送巨型 UDP 报文触发 IP 分片。
     */
    public static final int MAX_EDNS_PAYLOAD = 4096;
    /** 客户端未声明或声明无效 payload size 时的经典 UDP 上限。 */
    public static final int DEFAULT_EDNS_PAYLOAD = 512;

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
        // RA 位（RFC 1035 §4.1.1）：按流水线出口（finish）校准后的 recursionAvailable
        // 决定，这里只做安全位运算，绝不重建 Header 覆盖 QR/RD/TC 等其他标志。
        // 命中本地 Zone（权威/部分权威）时流水线强制 RA=0；外部解析按全局递归开关。
        if (response.recursionAvailable()) {
            header.setFlag(Flags.RA);
        } else {
            header.unsetFlag(Flags.RA);
        }
        if (response.authoritative()) {
            // 本地 Zone 权威应答：AA=1；缓存/上游透传保持 AA=0
            header.setFlag(Flags.AA);
        }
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
        OPTRecord queryOpt = query.getOPT();
        if (queryOpt != null) {
            // EDNS0 动态协商（RFC 6891 §6.1.1）：应答 OPT 的 payload size 不得硬编码，
            // 取客户端声明值与安全上限 4096 的较小者；声明 <= 512 视为无效按经典上限处理。
            int clientPayload = queryOpt.getPayloadSize();
            int agreed = Math.min(Math.max(clientPayload, DEFAULT_EDNS_PAYLOAD), MAX_EDNS_PAYLOAD);
            resp.addRecord(new OPTRecord(agreed, Rcode.NOERROR, 0, 0), Section.ADDITIONAL);
        }
        return resp.toWire();
    }

    /**
     * 将内部记录转成 dnsjava Record。
     *
     * <p>本地 Zone 的 rdata 来自 dnsjava 自身的 {@code rdataToString()}，因此用
     * {@link Record#fromString} 以 {@link Name#root} 为 origin 回读即可无损还原；
     * 这样 A/AAAA/CNAME/NS/PTR/MX/TXT/SRV/SOA 无需逐个手写构造器。</p>
     *
     * <p>单条记录无法解析时打 WARN 日志后返回 {@code null}，由调用方跳过——
     * 一条毒化记录（如外部写入的超长 TXT）绝不允许静默丢失，也不允许拖垮
     * 整个应答；WARN 保证问题在日志中可见、可审计。</p>
     */
    private Record toDnsRecord(ResolvedRecord record) {
        try {
            Name owner = name(record.name());
            int type = record.type().code();
            return switch (record.type()) {
                case A, AAAA, CNAME, NS, PTR, MX, TXT, SRV, SOA ->
                        Record.fromString(owner, type, DClass.IN, record.ttl(),
                                record.value(), Name.root);
                default -> null;
            };
        } catch (IOException | RuntimeException e) {
            System.err.println("[WARN] 应答记录编码失败已跳过: " + record.name()
                    + " " + record.type() + " - " + e.getMessage());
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