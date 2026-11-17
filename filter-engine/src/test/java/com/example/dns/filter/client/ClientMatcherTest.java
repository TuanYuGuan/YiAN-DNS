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

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClientMatcherTest {

    @Test
    void 通配匹配所有() {
        ClientMatcher m = ClientMatcher.of("*");
        assertTrue(m.matches("192.168.1.1"));
        assertTrue(m.matches("::1"));
    }

    @Test
    void 单地址匹配() {
        ClientMatcher m = ClientMatcher.of("192.168.1.10");
        assertTrue(m.matches("192.168.1.10"));
        assertFalse(m.matches("192.168.1.11"));
    }

    @Test
    void 带端口地址可匹配() {
        ClientMatcher m = ClientMatcher.of("192.168.1.10");
        assertTrue(m.matches("192.168.1.10:5353"));
    }

    @Test
    void IPv4CIDR匹配() {
        ClientMatcher m = ClientMatcher.of("192.168.1.0/24");
        assertTrue(m.matches("192.168.1.255"));
        assertFalse(m.matches("192.168.2.1"));
    }

    @Test
    void 非字节边界CIDR匹配() {
        ClientMatcher m = ClientMatcher.of("10.0.0.0/12");
        assertTrue(m.matches("10.15.255.254"));
        assertFalse(m.matches("10.16.0.1"));
    }

    @Test
    void IPv6匹配() {
        ClientMatcher m = ClientMatcher.of("::1");
        assertTrue(m.matches("::1"));
        assertFalse(m.matches("2001:db8::1"));
    }

    @Test
    void IPv6CIDR匹配() {
        ClientMatcher m = ClientMatcher.of("2001:db8::/32");
        assertTrue(m.matches("2001:db8:1234::1"));
        assertFalse(m.matches("2001:db9::1"));
    }

    @Test
    void 逗号组合任一匹配() {
        ClientMatcher m = ClientMatcher.of("192.168.1.0/24,10.0.0.5");
        assertTrue(m.matches("192.168.1.7"));
        assertTrue(m.matches("10.0.0.5"));
        assertFalse(m.matches("172.16.0.1"));
    }

    @Test
    void 地址族不同不匹配() {
        ClientMatcher m = ClientMatcher.of("192.168.1.0/24");
        assertFalse(m.matches("::1"));
    }

    @Test
    void 非法表达式抛异常() {
        assertThrows(IllegalArgumentException.class, () -> ClientMatcher.of("999.1.1.1"));
        assertThrows(IllegalArgumentException.class, () -> ClientMatcher.of(" "));
    }
}