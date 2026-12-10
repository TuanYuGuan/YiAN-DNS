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

package com.example.dns.upstream.transport;

import com.example.dns.upstream.UpstreamEndpoint;
import com.example.dns.upstream.UpstreamProtocol;

import java.net.InetSocketAddress;

/**
 * 按 UpstreamEndpoint 协议创建对应传输通道。
 * UDP/TCP/DoT 目标地址经系统解析（支持域名或 IP）；DoH 走 URI 由 HttpClient 解析。
 */
public final class TransportFactory {

    private TransportFactory() {
    }

    public static UpstreamTransport create(UpstreamEndpoint endpoint) {
        return switch (endpoint.protocol()) {
            case UDP -> new UdpUpstreamTransport(resolve(endpoint));
            case TCP -> new TcpUpstreamTransport(resolve(endpoint));
            case DOT -> new DotUpstreamTransport(resolve(endpoint), endpoint.tlsServerName());
            case DOH -> new DohUpstreamTransport(endpoint);
            case YIANLINK -> new YiANLinkUpstreamTransport(resolve(endpoint), endpoint.psk());
        };
    }

    private static InetSocketAddress resolve(UpstreamEndpoint endpoint) {
        InetSocketAddress address = new InetSocketAddress(endpoint.address(), endpoint.port());
        if (address.isUnresolved()) {
            throw new IllegalArgumentException("上游地址无法解析: " + endpoint.authority());
        }
        return address;
    }
}