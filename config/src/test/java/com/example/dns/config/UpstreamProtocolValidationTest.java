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


import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 上游协议校验：HTTP 明文协议必须被明确拒绝（DoH 只能通过 https/doh）。
 */
class UpstreamProtocolValidationTest {

    @Test
    void HTTP明文上游被拒绝() {
        DnsConfig config = new DnsConfig(
                DnsConfig.ServerConfig.defaults(), DnsConfig.StorageConfig.defaults(),
                List.of(new DnsConfig.UpstreamEntry("223.5.5.5", "HTTP")),
                UpstreamPolicy.defaults(),
                DnsConfig.FilterConfig.defaults(), DnsConfig.CacheConfig.defaults(),
                DnsConfig.LoggingConfig.defaults(), DnsConfig.WebConfig.defaults(),
                YiANLinkConfig.defaults(), Map.of(), List.of());

        List<ConfigError> errors = config.validate();

        assertTrue(errors.stream().anyMatch(e ->
                        e.path().equals("upstreams[0].protocol")
                                && e.message().contains("不支持 HTTP 明文上游")),
                "HTTP 明文上游必须被明确拒绝: " + errors);
    }

    @Test
    void 四种受支持协议均通过() {
        for (String protocol : List.of("UDP", "TCP", "DOT", "DOH")) {
            DnsConfig config = new DnsConfig(
                    DnsConfig.ServerConfig.defaults(), DnsConfig.StorageConfig.defaults(),
                    List.of(new DnsConfig.UpstreamEntry("223.5.5.5", protocol)),
                    UpstreamPolicy.defaults(),
                    DnsConfig.FilterConfig.defaults(), DnsConfig.CacheConfig.defaults(),
                    DnsConfig.LoggingConfig.defaults(), DnsConfig.WebConfig.defaults(),
                    YiANLinkConfig.defaults(), Map.of(), List.of());

            List<ConfigError> errors = config.validate();
            assertTrue(errors.stream().noneMatch(e ->
                            e.path().equals("upstreams[0].protocol")),
                    protocol + " 应被允许: " + errors);
        }
    }
}