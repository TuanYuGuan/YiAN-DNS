package com.example.dns.config;

/**
 * YiAN-Link 私有应用层传输配置（yianlink 段）。
 *
 * <p>该服务只负责搬运加密后的 DNS 原始报文，不参与解析/缓存/过滤等业务逻辑。
 * psk 为 256 位（32 字节）Base64 预共享密钥，enabled=true 时必填；端口默认 6833。</p>
 */
public record YiANLinkConfig(boolean enabled, int port, String psk) {

    public static final int DEFAULT_PORT = 6833;

    public YiANLinkConfig {
        psk = psk == null ? "" : psk.trim();
    }

    public static YiANLinkConfig defaults() {
        return new YiANLinkConfig(false, DEFAULT_PORT, "");
    }
}