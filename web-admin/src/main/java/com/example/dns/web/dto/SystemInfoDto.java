package com.example.dns.web.dto;

/**
 * 系统运行状态：供设置页“系统状态”板块 3 秒局部轮询使用。
 * <p>负载、内存等“不可用”场景统一返回 -1，由前端展示为 N/A。</p>
 */
public record SystemInfoDto(
        long uptimeMillis,
        int threadCount,
        double load1,
        double load5,
        double load15,
        long heapUsedBytes,
        long heapMaxBytes,
        long stackUsedBytes,
        long directUsedBytes,
        long directMaxBytes,
        long youngGcCount,
        long oldGcCount,
        long youngGcTimeMs,
        long oldGcTimeMs,
        long recentGcPauseMs,
        long totalGcTimeMs,
        String osName,
        String osVersion,
        String osArch,
        String javaVersion
) {
}