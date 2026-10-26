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