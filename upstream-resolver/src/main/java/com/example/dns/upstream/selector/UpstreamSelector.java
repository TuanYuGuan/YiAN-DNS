package com.example.dns.upstream.selector;

import com.example.dns.api.DnsRequest;
import com.example.dns.upstream.UpstreamCandidate;

import java.util.List;

/**
 * 上游选择策略：为一次查询返回按"尝试顺序"排列的候选列表，
 * 转发器按序尝试直至成功或耗尽（配合熔断健康过滤与 maxUpstreamAttempts）。
 */
public interface UpstreamSelector {

    List<UpstreamCandidate> candidates(DnsRequest request);
}