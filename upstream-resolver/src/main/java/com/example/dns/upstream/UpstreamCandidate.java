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

import com.example.dns.upstream.health.UpstreamHealth;
import com.example.dns.upstream.transport.UpstreamTransport;

import java.util.Objects;

/**
 * 可调度的上游候选：配置 + 传输通道 + 健康状态。
 */
public record UpstreamCandidate(
        UpstreamEndpoint endpoint,
        UpstreamTransport transport,
        UpstreamHealth health
) {

    public UpstreamCandidate {
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(transport, "transport");
        Objects.requireNonNull(health, "health");
    }

    public String authority() {
        return transport.authority();
    }
}