/**
 * 协议内核：dnsjava 编解码（DnsjavaCodec）、响应工厂（NOERROR/NXDOMAIN/REFUSED、
 * A/AAAA/CNAME 记录）、贯穿对象 DnsExchange 与域名工具。
 * 依赖 dns-server-api 与 dnsjava，不依赖代理/过滤等上层模块。
 */
package com.example.dns.core;