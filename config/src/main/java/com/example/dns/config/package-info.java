/**
 * 配置管理：DnsConfig 为唯一配置契约；YAML（SnakeYAML）/JSON（Jackson）配置来源，
 * 内置默认 → 用户配置 → 运行时覆盖层三层深合并，ConfigValidator 启动强校验，
 * DnsConfigManager 提供按段变更通知与 DnsConfigProvider 插件访问。示例见 config.example.yaml。
 */
package com.example.dns.config;