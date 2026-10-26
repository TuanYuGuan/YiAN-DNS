package com.example.dns.upstream.transport;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * TCP 上游：明文 DNS over TCP（RFC 1035 长度前缀）。
 */
public final class TcpUpstreamTransport extends AbstractStreamUpstreamTransport {

    public TcpUpstreamTransport(InetSocketAddress server) {
        super(server);
    }

    @Override
    protected Socket connect(int connectTimeoutMs, int readTimeoutMs) throws IOException {
        Socket socket = new Socket();
        try {
            socket.connect(server(), connectTimeoutMs);
            return socket;
        } catch (IOException e) {
            socket.close();
            throw e;
        }
    }
}