/**
 * 插件扩展接口（无热加载/卸载）：扩展方实现 {@link DnsPlugin} 及其功能子接口
 * {@link DnsRequestFilter}、{@link DnsResponseFilter}、{@link DnsUpstreamProvider}、
 * {@link DnsCacheProvider}、{@link DnsConfigProvider}、{@link DnsMetricsCollector}，
 * 在 jar 的 META-INF/services 中声明后放入 plugins/ 目录，由 ServiceLoader 在启动期装载一次。
 * 本模块仅依赖 dns-server-api，零第三方依赖，保证扩展方编译隔离。
 */
package com.example.dns.plugin;