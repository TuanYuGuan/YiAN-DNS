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

import java.util.Objects;

/**
 * 单个上游 DNS 服务器的配置：地址、端口、协议、单次超时、优先级、DoH 路径、DoT SNI
 * 与 YiAN-Link 预共享密钥。
 * timeoutMs <= 0 时由 UpstreamConfig 使用默认超时。
 * priority 越小越优先（PRIORITY/FAILOVER 策略按此排序）；网关路径
 * （{@code DnsGatewayApplication.toEndpoint}）恒传 0，仅当库调用方自行设置时该字段才有意义。
 * psk 仅 {@link UpstreamProtocol#YIANLINK} 使用（256 位 Base64），其余协议为 null。
 */
public record UpstreamEndpoint(
        String address,
        int port,
        UpstreamProtocol protocol,
        long timeoutMs,
        int priority,
        String dohPath,
        String tlsServerName,
        String psk
) {

    public static final String DEFAULT_DOH_PATH = "/dns-query";

    public UpstreamEndpoint {
        Objects.requireNonNull(address, "address");
        Objects.requireNonNull(protocol, "protocol");
        if (address.isBlank()) {
            throw new IllegalArgumentException("address 不能为空");
        }
        if (port <= 0 || port > 65535) {
            throw new IllegalArgumentException("port out of range: " + port);
        }
        dohPath = (dohPath == null || dohPath.isBlank()) ? DEFAULT_DOH_PATH : dohPath;
        psk = (psk == null || psk.isBlank()) ? null : psk.trim();
    }

    /** 兼容旧七参构造：无 YiAN-Link 密钥（仅非 YIANLINK 协议使用）。 */
    public UpstreamEndpoint(String address, int port, UpstreamProtocol protocol,
                            long timeoutMs, int priority, String dohPath, String tlsServerName) {
        this(address, port, protocol, timeoutMs, priority, dohPath, tlsServerName, null);
    }

    public static UpstreamEndpoint udp(String host, int port) {
        return new UpstreamEndpoint(host, port, UpstreamProtocol.UDP, 0, 0, null, null);
    }

    public static UpstreamEndpoint tcp(String host, int port) {
        return new UpstreamEndpoint(host, port, UpstreamProtocol.TCP, 0, 0, null, null);
    }

    public static UpstreamEndpoint dot(String host, int port, String tlsServerName) {
        return new UpstreamEndpoint(host, port, UpstreamProtocol.DOT, 0, 0, null, tlsServerName);
    }

    public static UpstreamEndpoint doh(String host, int port, String path) {
        return new UpstreamEndpoint(host, port, UpstreamProtocol.DOH, 0, 0, path, null);
    }

    /** YiAN-Link 上游条目：psk 为 256 位 Base64 预共享密钥（与对端监听配置一致）。 */
    public static UpstreamEndpoint yianlink(String host, int port, String psk) {
        return new UpstreamEndpoint(host, port, UpstreamProtocol.YIANLINK, 0, 0, null, null, psk);
    }

    public UpstreamEndpoint withTimeout(long timeoutMs) {
        return new UpstreamEndpoint(address, port, protocol, timeoutMs, priority,
                dohPath, tlsServerName, psk);
    }

    public UpstreamEndpoint withPriority(int newPriority) {
        return new UpstreamEndpoint(address, port, protocol, timeoutMs, newPriority,
                dohPath, tlsServerName, psk);
    }

    public String authority() {
        return address + ":" + port;
    }
}