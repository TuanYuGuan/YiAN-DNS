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

package com.example.dns.filter;

import com.example.dns.api.DnsRequest;
import com.example.dns.core.util.DomainName;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class InMemoryFilterEngine implements FilterEngine {

    private volatile Set<String> blocklist = ConcurrentHashMap.newKeySet();
    private volatile Set<String> allowlist = ConcurrentHashMap.newKeySet();

    @Override
    public FilterDecision evaluate(String normalizedQname) {
        String qname = DomainName.normalize(normalizedQname);
        for (String allowed : allowlist) {
            if (DomainName.isSubdomainOf(qname, allowed)) {
                return FilterDecision.ALLOW;
            }
        }
        for (String blocked : blocklist) {
            if (DomainName.isSubdomainOf(qname, blocked)) {
                return FilterDecision.BLOCK;
            }
        }
        return FilterDecision.DEFAULT;
    }

    /**
     * 分段评估：本引擎只持有本地名单，白名单段查 allowlist、本地规则段查 blocklist、
     * 云端两段恒放行（云端组由 {@code UserAwareFilterEngine} 的动态组承载）。
     */
    @Override
    public FilterResult evaluateStage(DnsRequest request, FilterStage stage) {
        String qname = DomainName.normalize(request.normalizedQname());
        if (stage == FilterStage.LOCAL_RULES) {
            for (String blocked : blocklist) {
                if (DomainName.isSubdomainOf(qname, blocked)) {
                    return FilterResult.blockedNx();
                }
            }
            return FilterResult.allowed();
        }
        if (stage == FilterStage.LOCAL_ALLOWLIST) {
            for (String allowed : allowlist) {
                if (DomainName.isSubdomainOf(qname, allowed)) {
                    return FilterResult.allowedBy(allowed, "allowlist");
                }
            }
        }
        return FilterResult.allowed();
    }

    @Override
    public void reload() {
    }

    public void setBlocklist(Set<String> entries) {
        Set<String> next = ConcurrentHashMap.newKeySet();
        for (String entry : entries) {
            String normalized = DomainName.normalize(entry);
            if (!normalized.isEmpty()) {
                next.add(normalized);
            }
        }
        this.blocklist = next;
    }

    public void setAllowlist(Set<String> entries) {
        Set<String> next = ConcurrentHashMap.newKeySet();
        for (String entry : entries) {
            String normalized = DomainName.normalize(entry);
            if (!normalized.isEmpty()) {
                next.add(normalized);
            }
        }
        this.allowlist = next;
    }
}