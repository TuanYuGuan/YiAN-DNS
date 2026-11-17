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