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

package com.example.dns.filter.client;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * 客户端 IP / CIDR 匹配器，支持单地址、CIDR 段、逗号组合与通配 "*"。
 */
public final class ClientMatcher {

    private record Segment(byte[] network, int prefix) {
    }

    private final String spec;
    private final boolean wildcard;
    private final List<Segment> segments;

    private ClientMatcher(String spec, boolean wildcard, List<Segment> segments) {
        this.spec = spec;
        this.wildcard = wildcard;
        this.segments = segments;
    }

    public static ClientMatcher of(String spec) {
        Objects.requireNonNull(spec, "spec");
        String trimmed = spec.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("客户端匹配表达式不能为空");
        }
        if (trimmed.equals("*") || trimmed.equalsIgnoreCase("all")) {
            return new ClientMatcher(trimmed, true, List.of());
        }
        String[] parts = trimmed.split(",");
        List<Segment> segments = new ArrayList<>(parts.length);
        for (String part : parts) {
            String p = part.trim();
            if (p.isEmpty()) {
                continue;
            }
            segments.add(parseSegment(p));
        }
        if (segments.isEmpty()) {
            throw new IllegalArgumentException("客户端匹配表达式无有效段: " + spec);
        }
        return new ClientMatcher(trimmed, false, List.copyOf(segments));
    }

    private static Segment parseSegment(String p) {
        String addrPart = p;
        int prefix = -1;
        int slash = p.indexOf('/');
        if (slash >= 0) {
            addrPart = p.substring(0, slash).trim();
            prefix = Integer.parseInt(p.substring(slash + 1).trim());
        }
        byte[] raw = parseAddressBytes(addrPart);
        if (raw == null) {
            throw new IllegalArgumentException("无法解析客户端地址: " + p);
        }
        if (prefix < 0) {
            prefix = raw.length * 8;
        }
        int max = raw.length * 8;
        if (prefix > max) {
            throw new IllegalArgumentException("前缀长度超界: " + p);
        }
        byte[] network = raw.clone();
        applyMask(network, prefix);
        return new Segment(network, prefix);
    }

    public boolean matches(String clientAddress) {
        if (wildcard) {
            return true;
        }
        byte[] raw = parseAddressBytes(stripPort(clientAddress));
        if (raw == null) {
            return false;
        }
        for (Segment segment : segments) {
            if (segment.network().length == raw.length && matchPrefix(raw, segment)) {
                return true;
            }
        }
        return false;
    }

    public String spec() {
        return spec;
    }

    private static boolean matchPrefix(byte[] addr, Segment segment) {
        byte[] network = segment.network();
        int prefix = segment.prefix();
        int fullBytes = prefix / 8;
        int remBits = prefix % 8;
        for (int i = 0; i < fullBytes; i++) {
            if (addr[i] != network[i]) {
                return false;
            }
        }
        if (remBits > 0) {
            int mask = 0xFF << (8 - remBits) & 0xFF;
            if ((addr[fullBytes] & mask) != (network[fullBytes] & mask)) {
                return false;
            }
        }
        return true;
    }

    private static void applyMask(byte[] network, int prefix) {
        int fullBytes = prefix / 8;
        int remBits = prefix % 8;
        if (remBits > 0 && fullBytes < network.length) {
            int mask = 0xFF << (8 - remBits) & 0xFF;
            network[fullBytes] &= mask;
            for (int i = fullBytes + 1; i < network.length; i++) {
                network[i] = 0;
            }
        } else {
            for (int i = fullBytes; i < network.length; i++) {
                network[i] = 0;
            }
        }
    }

    public static byte[] parseAddressBytes(String address) {
        if (address == null || address.isEmpty()) {
            return null;
        }
        String host = address.trim();
        if (host.startsWith("[")) {
            int end = host.indexOf(']');
            if (end > 0) {
                host = host.substring(1, end);
            }
        }
        try {
            return InetAddress.getByName(host).getAddress();
        } catch (Exception ex) {
            return null;
        }
    }

    static String stripPort(String address) {
        if (address == null || address.isEmpty()) {
            return address;
        }
        String s = address.trim();
        if (s.startsWith("[")) {
            int close = s.indexOf(']');
            if (close > 0) {
                return s.substring(0, close + 1);
            }
            return s;
        }
        int firstColon = s.indexOf(':');
        int lastColon = s.lastIndexOf(':');
        if (firstColon > 0 && firstColon == lastColon) {
            return s.substring(0, firstColon);
        }
        return s;
    }
}