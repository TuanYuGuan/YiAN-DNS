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

package com.example.dns.upstream;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * 上游转发总配置：多服务器列表、负载策略、并发上限、重试与熔断参数。
 * 通过 {@link #builder()} 构造，未显式设置的项使用内置默认值。
 */
public final class UpstreamConfig {

    public static final long DEFAULT_ENDPOINT_TIMEOUT_MS = 2_000;
    public static final long DEFAULT_TOTAL_TIMEOUT_MS = 8_000;
    public static final int DEFAULT_MAX_CONCURRENT = 512;
    public static final int DEFAULT_FAILURE_THRESHOLD = 3;
    public static final long DEFAULT_COOLDOWN_MS = 10_000;

    private final List<UpstreamEndpoint> endpoints;
    private final LoadBalanceStrategy strategy;
    private final int maxConcurrent;
    private final int maxUpstreamAttempts;
    private final int retriesPerUpstream;
    private final long endpointTimeoutMs;
    private final long totalTimeoutMs;
    private final int failureThreshold;
    private final long cooldownMs;


    private UpstreamConfig(Builder b) {
        if (b.endpoints.isEmpty()) {
            throw new IllegalArgumentException("至少配置一个上游服务器");
        }
        this.endpoints = List.copyOf(b.endpoints);
        this.strategy = b.strategy;
        this.maxConcurrent = b.maxConcurrent;
        this.maxUpstreamAttempts = b.maxUpstreamAttempts;
        this.retriesPerUpstream = b.retriesPerUpstream;
        this.endpointTimeoutMs = b.endpointTimeoutMs;
        this.totalTimeoutMs = b.totalTimeoutMs;
        this.failureThreshold = b.failureThreshold;
        this.cooldownMs = b.cooldownMs;

    }

    public List<UpstreamEndpoint> endpoints() {
        return endpoints;
    }

    public LoadBalanceStrategy strategy() {
        return strategy;
    }

    public int maxConcurrent() {
        return maxConcurrent;
    }

    /** 单次请求最多尝试多少个不同上游；0 表示不限（全部尝试）。 */
    public int maxUpstreamAttempts() {
        return maxUpstreamAttempts;
    }

    /** 单个上游失败后的额外重试次数（同上游重发）。 */
    public int retriesPerUpstream() {
        return retriesPerUpstream;
    }

    public long endpointTimeoutMs() {
        return endpointTimeoutMs;
    }

    public long totalTimeoutMs() {
        return totalTimeoutMs;
    }

    public int failureThreshold() {
        return failureThreshold;
    }

    public long cooldownMs() {
        return cooldownMs;
    }


    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {

        private final List<UpstreamEndpoint> endpoints = new ArrayList<>();
        private LoadBalanceStrategy strategy = LoadBalanceStrategy.ROUND_ROBIN;
        private int maxConcurrent = DEFAULT_MAX_CONCURRENT;
        private int maxUpstreamAttempts = 0;
        private int retriesPerUpstream = 0;
        private long endpointTimeoutMs = DEFAULT_ENDPOINT_TIMEOUT_MS;
        private long totalTimeoutMs = DEFAULT_TOTAL_TIMEOUT_MS;
        private int failureThreshold = DEFAULT_FAILURE_THRESHOLD;
        private long cooldownMs = DEFAULT_COOLDOWN_MS;


        public Builder endpoint(UpstreamEndpoint endpoint) {
            endpoints.add(Objects.requireNonNull(endpoint, "endpoint"));
            return this;
        }

        public Builder endpoints(List<UpstreamEndpoint> list) {
            list.forEach(this::endpoint);
            return this;
        }

        public Builder strategy(LoadBalanceStrategy strategy) {
            this.strategy = Objects.requireNonNull(strategy, "strategy");
            return this;
        }

        public Builder maxConcurrent(int maxConcurrent) {
            if (maxConcurrent <= 0) {
                throw new IllegalArgumentException("maxConcurrent 必须为正数");
            }
            this.maxConcurrent = maxConcurrent;
            return this;
        }

        public Builder maxUpstreamAttempts(int attempts) {
            if (attempts < 0) {
                throw new IllegalArgumentException("maxUpstreamAttempts 不能为负");
            }
            this.maxUpstreamAttempts = attempts;
            return this;
        }

        public Builder retriesPerUpstream(int retries) {
            if (retries < 0) {
                throw new IllegalArgumentException("retriesPerUpstream 不能为负");
            }
            this.retriesPerUpstream = retries;
            return this;
        }

        public Builder endpointTimeout(long timeoutMs) {
            if (timeoutMs <= 0) {
                throw new IllegalArgumentException("endpointTimeout 必须为正数");
            }
            this.endpointTimeoutMs = timeoutMs;
            return this;
        }

        public Builder totalTimeout(long timeoutMs) {
            if (timeoutMs <= 0) {
                throw new IllegalArgumentException("totalTimeout 必须为正数");
            }
            this.totalTimeoutMs = timeoutMs;
            return this;
        }

        public Builder failureThreshold(int threshold) {
            if (threshold <= 0) {
                throw new IllegalArgumentException("failureThreshold 必须为正数");
            }
            this.failureThreshold = threshold;
            return this;
        }

        public Builder cooldown(long cooldownMs) {
            if (cooldownMs <= 0) {
                throw new IllegalArgumentException("cooldown 必须为正数");
            }
            this.cooldownMs = cooldownMs;
            return this;
        }

        public UpstreamConfig build() {
            return new UpstreamConfig(this);
        }
    }
}