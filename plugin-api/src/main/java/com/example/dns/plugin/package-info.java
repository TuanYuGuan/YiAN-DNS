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

/**
 * 插件扩展接口（无热加载/卸载）：扩展方实现 {@link DnsPlugin} 及其功能子接口
 * {@link DnsRequestFilter}、{@link DnsResponseFilter}、{@link DnsUpstreamProvider}、
 * {@link DnsCacheProvider}、{@link DnsConfigProvider}、{@link DnsMetricsCollector}，
 * 在 jar 的 META-INF/services 中声明后放入 plugins/ 目录，由 ServiceLoader 在启动期装载一次。
 * 本模块仅依赖 dns-server-api，零第三方依赖，保证扩展方编译隔离。
 */
package com.example.dns.plugin;