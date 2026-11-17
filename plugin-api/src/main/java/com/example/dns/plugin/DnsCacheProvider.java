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

package com.example.dns.plugin;

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;

import java.time.Duration;
import java.util.Optional;

public interface DnsCacheProvider extends DnsPlugin {

    Optional<DnsResponse> get(DnsRequest request);

    void put(DnsRequest request, DnsResponse response, Duration ttl);

    void invalidate(DnsRequest request);

    void clear();
}