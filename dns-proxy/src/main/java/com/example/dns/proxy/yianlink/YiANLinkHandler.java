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

package com.example.dns.proxy.yianlink;

import java.net.InetSocketAddress;

/**
 * YiAN-Link 与 DNS 业务之间的唯一解耦点。
 *
 * <p>传输层只负责解密出原始 DNS 报文并交给你，返回的字节数组会按原 StreamId 加密回传。
 * 实现类可以查缓存、转发上游或做任何自定义处理，YiAN-Link 不关心具体逻辑。</p>
 *
 * <p>{@code clientIp} 为该帧所属 TCP 连接的真实对端地址（IP + 端口），
 * 供查询日志记录与基于 IP 的黑白名单、限流等安全策略使用，不得使用占位地址。</p>
 *
 * <p>返回 null 表示该查询被业务链路丢弃（传输层不回包，但连接保持）。</p>
 */
@FunctionalInterface
public interface YiANLinkHandler {

    byte[] onDnsPayloadReceived(byte[] rawDnsPayload, InetSocketAddress clientIp);
}