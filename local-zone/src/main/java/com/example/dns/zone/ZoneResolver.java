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

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;

import java.util.Optional;

/**
 * 本地 Zone 查询入口：在缓存未命中后、Split DNS / 上游转发之前调用。
 *
 * <p>返回 {@link Optional#empty()} 表示「不属于任何本地权威区」，调用方应继续走缓存后的
 * 上游链路；返回应答则表示命中本地 Zone，调用方必须直接返回、不再访问上游。</p>
 *
 * <p>实现必须无锁、非阻塞，并保证返回应答的 {@link DnsResponse#authoritative()} 为 true。</p>
 */
public interface ZoneResolver {

    /**
     * 尝试用本地权威区回答查询。
     *
     * @param request 已解码的 DNS 请求（clientAddress 为 IP 字面量）
     * @return 命中时返回权威应答；未命中返回 {@link Optional#empty()}
     */
    Optional<DnsResponse> resolve(DnsRequest request);
}