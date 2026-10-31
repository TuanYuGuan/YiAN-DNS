package com.example.dns.web.dto;

/** 系统操作响应：重启/关闭指令已受理。 */
public record SystemActionResponse(boolean accepted, String message) {
}