package com.example.dns.core.codec;

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;

/**
 * DNS 报文编解码门面。阶段 2 接入 dnsjava 实现；
 * 当前为骨架，仅定义契约。
 */
public interface DnsCodec {

    DnsRequest decodeQuery(byte[] packet, String clientAddress, long receivedAtEpochMs);

    byte[] encodeResponse(DnsResponse response, byte[] originalQuery);
}