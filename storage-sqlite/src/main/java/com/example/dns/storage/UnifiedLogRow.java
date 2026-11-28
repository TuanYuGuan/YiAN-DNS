/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

/**
 * 统一日志行（ALL 混合视图，{@code error_logs} + {@code slow_logs} 两张最重要
 * 日志表的聚合投影）。
 *
 * <p>刻意不对四张日志表做全量 {@code UNION ALL}：审计/运行日志表没有行数硬上限，
 * 混入聚合会把 ORDER BY 合并代价推高；error/slow 受 20k/50k 行上限约束，
 * 双分支归并排序代价有界（见 {@link UnifiedLogDao}）。不属于本行的字段
 * 使用空串/0 占位，保证列形状稳定。</p>
 *
 * @param logType          来源标记：{@code ERROR} / {@code SLOW}
 * @param timestampEpochMs 记录时间（epoch 毫秒）
 * @param level            错误等级（SLOW 行为空串）
 * @param exceptionClass   异常类名（SLOW 行为空串）
 * @param message          错误信息（SLOW 行为空串）
 * @param clientIp         客户端 IP（ERROR 行为空串）
 * @param domain           查询域名（ERROR 行为空串）
 * @param queryType        DNS 查询类型（ERROR 行为空串）
 * @param elapsedMs        解析耗时毫秒（ERROR 行为 0）
 */
public record UnifiedLogRow(String logType,
                            long timestampEpochMs,
                            String level,
                            String exceptionClass,
                            String message,
                            String clientIp,
                            String domain,
                            String queryType,
                            long elapsedMs) {
}