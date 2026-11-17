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

package com.example.dns.upstream.scheduler;

/**
 * 熔断状态视图（Backoff Controller）。
 *
 * <p>调度器在每个采样周期（默认 1 秒）查询一次该视图；返回 {@code true} 表示
 * 节点处于熔断 open 状态，其 Softmax 权重必须直接置 0，并且不参与 SWRR 选路。</p>
 *
 * <p>本仓库现存的熔断实现是 {@code com.example.dns.upstream.health.UpstreamHealth}，
 * 它按 {@code UpstreamCandidate} 持有，没有全局按 nodeId 查询的 API。接入时不需要修改
 * {@code UpstreamHealth}，用一行 lambda 适配即可：</p>
 *
 * <pre>{@code
 * Map<String, UpstreamHealth> healthByNode = ...; // key 为 endpoint.authority()
 * BackoffController backoff = nodeId -> {
 *     UpstreamHealth health = healthByNode.get(nodeId);
 *     return health != null && health.isOpen();
 * };
 * }</pre>
 *
 * <p>缺失节点（未登记的 nodeId）应返回 {@code false}，表示“未熔断”；节点注册完整性
 * 由装配方保证，调度器不把未知节点视为熔断，避免配置漂移时权重全部归零。</p>
 */
@FunctionalInterface
public interface BackoffController {

    /**
     * 节点当前是否处于熔断 open 状态。
     *
     * @param nodeId 节点唯一标识，必须与 {@link NodeMetrics#nodeId()} 一致
     * @return {@code true} 表示熔断，权重强制为 0
     */
    boolean isCircuitOpen(String nodeId);
}