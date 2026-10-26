/**
 * 过滤引擎（类 AdGuard Home）：域名黑白名单、通配符、正则、Adblock 语法解析，
 * 规则组与优先级、NXDOMAIN/自定义 IP/CNAME 重写、按用户档案选择名单。
 * 匹配索引为倒排域名后缀树 + 正则兜底，构建后不可变、查询无锁。依赖 dns-server-api、dns-core。
 */
package com.example.dns.filter;