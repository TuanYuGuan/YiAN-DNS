package com.example.dns.proxy.secure;

import com.example.dns.proxy.DnsProxyServer;

/**
 * 安全传输 DNS 服务端统一契约（DoT/DoH/DoQ）：
 * 在 {@link DnsProxyServer} 生命周期之上补充协议标识，便于装配、横幅与状态页统一展示。
 */
public interface SecureDnsServer extends DnsProxyServer, AutoCloseable {

    /** 协议标识（DoT/DoH/DoQ），用于日志、横幅与管理端展示。 */
    String protocol();

    @Override
    default void close() {
        stop();
    }
}