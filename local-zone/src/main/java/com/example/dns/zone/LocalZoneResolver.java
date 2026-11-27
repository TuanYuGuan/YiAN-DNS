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

import java.util.Objects;
import java.util.Optional;

/**
 * {@link ZoneResolver} 的默认实现：每次查询读取 {@link ZoneManager} 的 volatile 快照。
 *
 * <p>本类自身无可变状态，可被多个协议线程共享；热更新发生在快照构建完成后的一次
 * volatile 写，查询线程不会感知到半成品数据。</p>
 */
public final class LocalZoneResolver implements ZoneResolver {

    private final ZoneManager manager;

    /**
     * @param manager Zone 管理器，不可为 null
     */
    public LocalZoneResolver(ZoneManager manager) {
        this.manager = Objects.requireNonNull(manager, "manager");
    }

    @Override
    public Optional<DnsResponse> resolve(DnsRequest request) {
        return manager.snapshot().resolve(request);
    }
}