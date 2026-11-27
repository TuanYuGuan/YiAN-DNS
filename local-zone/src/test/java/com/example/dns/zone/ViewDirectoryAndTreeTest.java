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

package com.example.dns.zone;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

class ViewDirectoryAndTreeTest {

    private static ZoneView view(String name, String ip, int prefix) {
        return ZoneView.empty(name, new CidrBlock(IpAddress.parseLiteral(ip), prefix));
    }

    @Test
    void 解析IPv4网段目录名() {
        CidrBlock cidr = ViewDirectoryName.parse("v4_192.168.1.0_24");

        assertNotNull(cidr);
        assertEquals(4, cidr.ip().version());
        assertEquals(24, cidr.prefixLength());
        assertEquals("192.168.1.0", cidr.ip().toString());
    }

    @Test
    void 解析IPv6双冒号与链路本地目录名() {
        CidrBlock global = ViewDirectoryName.parse("v6_2001_db8__32");
        assertNotNull(global);
        assertEquals(6, global.ip().version());
        assertEquals(32, global.prefixLength());
        assertEquals("2001:db8:0:0:0:0:0:0", global.ip().toString());

        CidrBlock link = ViewDirectoryName.parse("v6_fe80__1_64");
        assertNotNull(link);
        assertEquals(64, link.prefixLength());
        assertEquals("fe80:0:0:0:0:0:0:1", link.ip().toString());
    }

    @Test
    void 非法目录名返回null() {
        assertNull(ViewDirectoryName.parse("default"));
        assertNull(ViewDirectoryName.parse("foo"));
        assertNull(ViewDirectoryName.parse("v4_192.168.1.0_33"));
        assertNull(ViewDirectoryName.parse("v6_2001_db8__129"));
        assertNull(ViewDirectoryName.parse("v4_bad_24"));
        assertNull(ViewDirectoryName.parse("v4_192.168.1.0"));
    }

    @Test
    void LPM最长前缀优先() {
        ZoneView v16 = view("v4_192.168.0.0_16", "192.168.0.0", 16);
        ZoneView v24 = view("v4_192.168.1.0_24", "192.168.1.0", 24);
        ViewTree tree = ViewTree.build(List.of(v16, v24));

        assertSame(v24, tree.lookup("192.168.1.5"));
        assertSame(v16, tree.lookup("192.168.2.5"));
        assertNull(tree.lookup("10.0.0.1"));
        assertEquals(2, tree.viewCount());
    }

    @Test
    void IPv6网段只匹配IPv6客户端() {
        ZoneView v6 = view("v6_2001_db8__32", "2001:db8::", 32);
        ViewTree tree = ViewTree.build(List.of(v6));

        assertSame(v6, tree.lookup("2001:db8::1"));
        assertNull(tree.lookup("192.168.1.1"));
        assertNull(tree.lookup("2001:db9::1"));
    }

    @Test
    void IPv4映射IPv6地址归一化为IPv4() {
        IpAddress mapped = IpAddress.parseLiteral("::ffff:192.168.1.5");

        assertNotNull(mapped);
        assertEquals(4, mapped.version());
        assertEquals("192.168.1.5", mapped.toString());
    }

    @Test
    void IPv6链路本地scope后缀被剥离() {
        IpAddress address = IpAddress.parseLiteral("fe80::1%eth0");

        assertNotNull(address);
        assertEquals(6, address.version());
        assertEquals("fe80:0:0:0:0:0:0:1", address.toString());
    }
}