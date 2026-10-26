package com.example.dns.upstream;

/**
 * 多上游选择策略：轮询、优先级、故障切换。
 */
public enum LoadBalanceStrategy {
    ROUND_ROBIN,
    PRIORITY,
    FAILOVER
}