package com.example.dns.web;

/**
 * 管理端“重置上游状态”动作：由装配方（DNS 网关）注入，清零熔断计数与 RTT 积分。
 */
@FunctionalInterface
public interface UpstreamStateResetter {

    /**
     * 执行重置。
     *
     * @return 面向运维人员的结果描述（由 API 原样返回）
     */
    String reset();
}