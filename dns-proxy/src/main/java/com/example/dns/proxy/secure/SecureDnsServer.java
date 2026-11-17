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