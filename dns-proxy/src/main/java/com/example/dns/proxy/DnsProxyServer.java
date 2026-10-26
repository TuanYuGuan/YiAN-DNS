package com.example.dns.proxy;

import java.io.IOException;
import java.net.InetSocketAddress;

public interface DnsProxyServer {

    void start() throws IOException;

    void stop();

    default InetSocketAddress localAddress() {
        return null;
    }
}