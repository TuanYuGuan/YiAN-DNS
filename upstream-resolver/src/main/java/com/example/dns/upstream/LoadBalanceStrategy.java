package com.example.dns.upstream;


/**
 * 多上游查询方式。
 *
 * <ul>
 *   <li>{@link #SEQUENTIAL}：严格按配置顺序逐个尝试，失败切换下一个；</li>
 *   <li>{@link #ROUND_ROBIN}：按配置顺序轮换起点，在健康上游间分摊查询；</li>
 *   <li>{@link #RANDOM}：每次随机打乱顺序后逐个尝试；</li>
 *   <li>{@link #PARALLEL}：同时向所有健康上游发起查询，采用最先返回的成功应答；</li>
 *   <li>{@link #PRIORITY}：按 priority 分组，组内轮询，当前组不可用时降级到下一组；</li>
 *   <li>{@link #FAILOVER}：按 priority 升序固定顺序尝试，健康候选在前、熔断候选垫底。</li>
 * </ul>
 */
public enum LoadBalanceStrategy {
    SEQUENTIAL,
    ROUND_ROBIN,
    RANDOM,
    PARALLEL,
    PRIORITY,
    FAILOVER;

    /** 配置字符串 → 枚举：仅识别 PARALLEL（并行请求），其余一律按负载均衡处理。 */
    public static LoadBalanceStrategy fromConfig(String value) {
        if (value == null || value.isBlank()) {
            return ROUND_ROBIN;
        }
        return "PARALLEL".equalsIgnoreCase(value.trim()) ? PARALLEL : ROUND_ROBIN;
    }
}