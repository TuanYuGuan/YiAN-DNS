package com.example.dns.plugin;

import java.util.Objects;

public record UpstreamServer(String address, int port, UpstreamProtocol protocol) {

    public UpstreamServer {
        Objects.requireNonNull(address, "address");
        Objects.requireNonNull(protocol, "protocol");
        if (port <= 0 || port > 65535) {
            throw new IllegalArgumentException("port out of range: " + port);
        }
    }

    public String authority() {
        return address + ":" + port;
    }
}