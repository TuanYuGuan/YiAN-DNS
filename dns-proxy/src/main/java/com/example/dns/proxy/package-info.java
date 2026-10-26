/**
 * DNS 代理：UDP 监听骨架（虚拟线程并发）+ 查询流水线编排
 * （插件钩子 → 过滤 → 缓存 → 上游 → 日志/指标）。阶段 3 完善会话表与 TCP。
 */
package com.example.dns.proxy;