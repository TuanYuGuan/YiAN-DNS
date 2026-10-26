package com.example.dns.filter;

import com.example.dns.api.DnsRequest;

/**
 * DNS 过滤引擎门面。
 * 旧接口 evaluate(String) 保留兼容；新代码使用 evaluate(DnsRequest) 获得
 * NXDOMAIN / 自定义 IP 重写等完整动作语义与按用户档案解析能力。
 */
public interface FilterEngine {

    FilterDecision evaluate(String normalizedQname);

    default FilterResult evaluate(DnsRequest request) {
        FilterDecision decision = evaluate(request.normalizedQname());
        return decision == FilterDecision.BLOCK
                ? FilterResult.blockedNx()
                : FilterResult.allowed();
    }

    void reload();
}