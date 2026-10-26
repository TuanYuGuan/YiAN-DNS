/**
 * Web 管理面（阶段 9）：JDK HttpServer + 虚拟线程执行器，REST API + Bearer 鉴权 + 静态仪表盘草案。
 * 与 DNS 数据面端口分离（独立端口/线程池）；管理面故障不影响查询路径。
 * 子包：auth（PBKDF2 + token 会话）、controller（7 组 REST 端点）、dto、http（路由/JSON）。
 */
package com.example.dns.web;