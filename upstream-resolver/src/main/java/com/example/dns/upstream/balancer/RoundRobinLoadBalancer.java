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

package com.example.dns.upstream.balancer;

import com.example.dns.upstream.Upstream;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public final class RoundRobinLoadBalancer implements LoadBalancer {

    private final List<Upstream> upstreams;
    private final AtomicInteger cursor = new AtomicInteger();

    public RoundRobinLoadBalancer(List<Upstream> upstreams) {
        this.upstreams = List.copyOf(upstreams);
        if (this.upstreams.isEmpty()) {
            throw new IllegalArgumentException("upstreams 不能为空");
        }
    }

    @Override
    public Upstream select() {
        int size = upstreams.size();
        int index = Math.floorMod(cursor.getAndIncrement(), size);
        for (int i = 0; i < size; i++) {
            Upstream candidate = upstreams.get((index + i) % size);
            if (candidate.isHealthy()) {
                return candidate;
            }
        }
        return upstreams.get(index);
    }
}