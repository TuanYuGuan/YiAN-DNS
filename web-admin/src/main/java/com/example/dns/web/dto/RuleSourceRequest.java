package com.example.dns.web.dto;

/**
 * 远程规则源写入请求：url 支持 http/https；name 可选；group=blocklist|allowlist|rewrite；
 * intervalSeconds 最小 60 秒，缺省 3600；enabled 缺省 true。
 */
public record RuleSourceRequest(String name, String url, String group,
                                Integer intervalSeconds, Boolean enabled) {

    public int normalizedIntervalSeconds() {
        return intervalSeconds == null ? 3600 : Math.max(60, intervalSeconds);
    }

    public boolean normalizedEnabled() {
        return enabled == null || enabled;
    }
}