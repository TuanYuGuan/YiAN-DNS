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

package com.example.dns.web.dto;

import java.util.List;

/**
 * 统一分页响应结构（REST 物理分页的唯一返回封装）。
 *
 * <p>核心契约字段：{@code total}（满足过滤条件的总记录数，独立 COUNT 查询取得）
 * 与 {@code rows}（当前页数据，SQL 层 {@code LIMIT ? OFFSET ?} 物理分页取得，
 * 服务端绝不全量加载后内存截取）；{@code limit}/{@code offset}/{@code type}
 * 为回显元数据，前端据此校正被服务端强制截断的取值（如 limit=10000 → 100）。</p>
 *
 * <p>序列化：{@code JsonSupport} 的 ObjectMapper 为 record 友好配置，
 * 直接输出 {@code {"total":…,"rows":[…],"limit":…,"offset":…,"type":…}}。</p>
 *
 * @param total  总记录数（与当前页行数无关）
 * @param rows   当前页数据列表（长度 &le; limit）
 * @param limit  服务端生效的每页条数（已强制截断，最大 100）
 * @param offset 服务端生效的偏移条数（已归一为非负）
 * @param type   本次查询的日志类型（{@code all}/{@code audit}/{@code error}/
 *               {@code runtime}/{@code slow}）
 * @param <T>    行数据类型
 */
public record PageResult<T>(long total,
                            List<T> rows,
                            int limit,
                            int offset,
                            String type) {
}