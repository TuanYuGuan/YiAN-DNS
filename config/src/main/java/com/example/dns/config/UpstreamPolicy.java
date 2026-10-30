package com.example.dns.config;

import java.util.Locale;
import java.util.Set;

/**
 * 上游查询方式配置（设置 → DNS 服务 → 上游查询方式），支持运行期热更新。
 *
 * <p>仅保留两种对外方式：
 * {@code ROUND_ROBIN}（负载均衡，一次查询一台上游服务器）与
 * {@code PARALLEL}（并行请求，同时查询所有上游服务器取最快应答）。
 * 旧配置中的 SEQUENTIAL/RANDOM/PRIORITY/FAILOVER 自动归一为 ROUND_ROBIN。</p>
 */
public record UpstreamPolicy(String strategy) {

    /** 负载均衡：一次查询一台上游服务器。 */
    public static final String LOAD_BALANCE = "ROUND_ROBIN";

    /** 并行请求：同时查询所有上游服务器，使用并行查询加速解析。 */
    public static final String PARALLEL = "PARALLEL";

    public static final String DEFAULT_STRATEGY = LOAD_BALANCE;

    public static final Set<String> SUPPORTED_STRATEGIES = Set.of(LOAD_BALANCE, PARALLEL);

    private static final Set<String> LEGACY_STRATEGIES =
            Set.of("SEQUENTIAL", "RANDOM", "PRIORITY", "FAILOVER");

    public UpstreamPolicy {
        strategy = strategy == null || strategy.isBlank()
                ? DEFAULT_STRATEGY : strategy.trim().toUpperCase(Locale.ROOT);
        if (LEGACY_STRATEGIES.contains(strategy)) {
            strategy = LOAD_BALANCE;
        }
    }

    public boolean isSupported() {
        return SUPPORTED_STRATEGIES.contains(strategy);
    }

    public static UpstreamPolicy defaults() {
        return new UpstreamPolicy(DEFAULT_STRATEGY);
    }
}