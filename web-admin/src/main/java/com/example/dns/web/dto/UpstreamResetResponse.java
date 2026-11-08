package com.example.dns.web.dto;

/**
 * 上游状态重置结果。
 *
 * @param ok      是否执行成功
 * @param message 结果描述（含受影响节点数）
 */
public record UpstreamResetResponse(boolean ok, String message) {
}