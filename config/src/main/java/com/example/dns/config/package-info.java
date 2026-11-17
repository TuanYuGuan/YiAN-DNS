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
 * 配置管理：DnsConfig 为唯一配置契约；YAML（SnakeYAML）/JSON（Jackson）配置来源，
 * 内置默认 → 用户配置 → 运行时覆盖层三层深合并，ConfigValidator 启动强校验，
 * DnsConfigManager 提供按段变更通知与 DnsConfigProvider 插件访问。示例见 config.example.yaml。
 */
package com.example.dns.config;