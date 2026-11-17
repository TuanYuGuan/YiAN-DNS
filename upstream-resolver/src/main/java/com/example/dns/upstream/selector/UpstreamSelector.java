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

package com.example.dns.upstream.selector;

import com.example.dns.api.DnsRequest;
import com.example.dns.upstream.UpstreamCandidate;

import java.util.List;

/**
 * 上游选择策略：为一次查询返回按"尝试顺序"排列的候选列表，
 * 转发器按序尝试直至成功或耗尽（配合熔断健康过滤与 maxUpstreamAttempts）。
 */
public interface UpstreamSelector {

    List<UpstreamCandidate> candidates(DnsRequest request);
}