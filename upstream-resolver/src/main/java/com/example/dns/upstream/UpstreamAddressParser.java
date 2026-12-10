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

import java.util.Locale;
import java.util.Objects;

/**
 * 上游地址解析：同时接受 URL 形式与 {@code host:port} 形式。
 *
 * <ul>
 *   <li>DoH：{@code https://doh.pub/dns-query}、{@code doh://doh.pub/dns-query}、
 *       {@code doh.pub/dns-query}、{@code doh.pub}（路径缺省由端点补 /dns-query）</li>
 *   <li>DoT：{@code tls://dot.pub}、{@code dot://dot.pub:853}、{@code dot.pub:853}</li>

 *   <li>UDP/TCP：{@code udp://1.1.1.1:53}、{@code tcp://1.1.1.1:53}、{@code 1.1.1.1:53}</li>
 *   <li>YiAN-Link：{@code yianlink://192.0.2.5:6833}、{@code 192.0.2.5:6833}
 *       （预共享密钥走上游条目独立 {@code psk} 字段，不随地址传递）</li>
 *   <li>IPv6：{@code [2606:4700::1111]:853}、{@code https://[2606:4700::1111]/dns-query}</li>
 * </ul>
 *
 * 解析结果中的 host 统一为不带方括号的裸主机名；未显式写端口时按协议取默认端口。
 * 地址前缀（scheme）只用于推导协议/默认端口与 DoH 路径，不会覆盖调用方指定的协议——
 * 二者不一致时直接报错，避免“配置选 DoH、地址却填 udp://”这类静默错配。
 */
public final class UpstreamAddressParser {

    /** 解析结果：裸主机名、端口、按 scheme 推导的协议、URL 路径（仅 DoH 可携带，其余为 null）。 */
    public record Parsed(String host, int port, UpstreamProtocol protocol, String dohPath) {
        public Parsed {
            Objects.requireNonNull(host, "host");
            Objects.requireNonNull(protocol, "protocol");
        }
    }

    private static final int DEFAULT_UDP_TCP_PORT = 53;
    private static final int DEFAULT_DOT_PORT = 853;
    private static final int DEFAULT_DOH_PORT = 443;
    private static final int DEFAULT_YIANLINK_PORT = 6833;


    private UpstreamAddressParser() {
    }

    /** 按地址前缀推导协议（无前缀时按 UDP），供域名分流等“地址自带协议”的场景使用。 */
    public static Parsed parse(String rawAddress) {
        return parseInternal(rawAddress, null);
    }

    /** 以调用方配置的协议为准：地址前缀必须与之一致，否则报错。 */
    public static Parsed parse(String rawAddress, UpstreamProtocol expected) {
        return parseInternal(rawAddress, Objects.requireNonNull(expected, "expected"));
    }

    private static Parsed parseInternal(String rawAddress, UpstreamProtocol expected) {
        String raw = rawAddress == null ? "" : rawAddress.trim();
        if (raw.isEmpty()) {
            throw new IllegalArgumentException("上游地址不能为空");
        }
        String value = raw;
        UpstreamProtocol schemeProtocol = null;
        int schemeEnd = raw.indexOf("://");
        if (schemeEnd > 0) {
            String scheme = raw.substring(0, schemeEnd).toLowerCase(Locale.ROOT);
            schemeProtocol = protocolOfScheme(scheme, raw);
            value = raw.substring(schemeEnd + 3);
        }
        UpstreamProtocol protocol = expected != null
                ? expected
                : (schemeProtocol == null ? UpstreamProtocol.UDP : schemeProtocol);
        if (expected != null && schemeProtocol != null && schemeProtocol != expected) {
            throw new IllegalArgumentException("地址前缀 " + raw.substring(0, schemeEnd)
                    + ":// 与所选协议 " + expected + " 不一致: " + raw);
        }
        if (value.isEmpty()) {
            throw new IllegalArgumentException("上游地址缺少主机名: " + raw);
        }

        // 去掉可选的 userinfo（RFC 3986），保留其后主机部分
        int at = value.lastIndexOf('@');
        if (at >= 0) {
            value = value.substring(at + 1);
        }

        // URL 路径：第一个 '/' 之后的内容（含 query），仅 DoH 接受路径
        int slash = value.indexOf('/');
        String dohPath = slash >= 0 ? value.substring(slash) : null;
        if (slash >= 0) {
            value = value.substring(0, slash);
        }
        if (protocol == UpstreamProtocol.DOH) {
            if (dohPath != null && dohPath.isEmpty()) {
                dohPath = null;
            }
        } else {
            if (dohPath != null && dohPath.length() > 1) {
                throw new IllegalArgumentException("仅 DoH 上游支持路径: " + raw);
            }
            dohPath = null;
        }

        int port = defaultPort(protocol);
        String host;
        if (value.startsWith("[")) {
            int close = value.indexOf(']');
            if (close < 0) {
                throw new IllegalArgumentException("IPv6 地址缺少右方括号: " + raw);
            }
            host = value.substring(1, close);
            String rest = value.substring(close + 1);
            if (!rest.isEmpty()) {
                if (!rest.startsWith(":")) {
                    throw new IllegalArgumentException("IPv6 地址端口格式错误: " + raw);
                }
                port = parsePort(rest.substring(1), raw);
            }
        } else {
            int firstColon = value.indexOf(':');
            int lastColon = value.lastIndexOf(':');
            if (firstColon >= 0 && firstColon == lastColon) {
                // 单一冒号：host:port
                host = value.substring(0, firstColon);
                port = parsePort(value.substring(firstColon + 1), raw);
            } else {
                // 无冒号，或含多个冒号的裸 IPv6 字面量
                host = value;
            }
        }
        host = host.trim();
        if (host.isEmpty()) {
            throw new IllegalArgumentException("上游地址缺少主机名: " + raw);
        }
        if (host.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalArgumentException("上游主机名不能包含空白: " + raw);
        }
        return new Parsed(host, port, protocol, dohPath);
    }

    private static UpstreamProtocol protocolOfScheme(String scheme, String raw) {
        return switch (scheme) {
            case "udp" -> UpstreamProtocol.UDP;
            case "tcp" -> UpstreamProtocol.TCP;
            case "dot", "tls" -> UpstreamProtocol.DOT;
            case "doh", "https" -> UpstreamProtocol.DOH;
            case "yianlink" -> UpstreamProtocol.YIANLINK;
            case "http" -> throw new IllegalArgumentException(
                    "DoH 上游必须使用 https:// 地址: " + raw);
            default -> throw new IllegalArgumentException(
                    "不支持的上游地址前缀: " + scheme + "://（允许 udp/tcp/tls/dot/https/doh/yianlink）");
        };
    }

    private static int defaultPort(UpstreamProtocol protocol) {
        return switch (protocol) {
            case UDP, TCP -> DEFAULT_UDP_TCP_PORT;
            case DOT -> DEFAULT_DOT_PORT;
            case DOH -> DEFAULT_DOH_PORT;
            case YIANLINK -> DEFAULT_YIANLINK_PORT;
        };
    }

    private static int parsePort(String value, String raw) {
        if (value.isEmpty()) {
            throw new IllegalArgumentException("上游地址端口为空: " + raw);
        }
        try {
            int port = Integer.parseInt(value);
            if (port < 1 || port > 65535) {
                throw new NumberFormatException();
            }
            return port;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("非法端口: " + value + "（地址: " + raw + "）");
        }
    }
}