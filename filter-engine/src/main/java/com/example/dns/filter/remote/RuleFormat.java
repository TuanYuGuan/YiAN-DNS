package com.example.dns.filter.remote;

/**
 * 规则文件格式识别结果，用于远程下载后的日志与统计；解析器本身兼容混合格式。
 */
public enum RuleFormat {
    EMPTY,
    ADBLOCK,
    HOSTS,
    DOMAINS,
    MIXED
}